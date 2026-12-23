//! rtld —— BORUIX 用户态动态链接器（阶段 5 / 3P5-1）。
//!
//! ## 架构决策：`ld.so` 模型
//!
//! 本系统的 `exec` 是**用户态读好镜像再交给内核**的（`Image::Slice`/`Image::Shm`），内核
//! **没有**"按路径读程序"的能力；而标准 `PT_INTERP` 自动装载要求内核按路径读解释器。
//! 故采用 `rtld <program> [args...]`：rtld 自己读文件、自己 mmap、自己做重定位。
//! **内核不需要理解 ELF 重定位**（S13 边界）。
//!
//! ## 能力
//!
//! 1. 解析 ELF64 头/程序头/`PT_DYNAMIC`；
//! 2. 一次 mmap 覆盖全部 `PT_LOAD` 的跨度（保证段间相对偏移不变）+ 拷贝 + 补零 bss + 逐段 mprotect；
//! 3. **`DT_NEEDED` 递归装载**（在程序所在目录与 `/lib` 中查找）；
//! 4. **跨模块符号解析**（主对象优先，其后按装载顺序）；
//! 5. 重定位：`R_X86_64_RELATIVE` / `GLOB_DAT` / `JUMP_SLOT`；
//! 6. 调用导出符号（验收用）。
//!
//! **尚未做（如实声明）**：跳到 `e_entry`（现为调用导出函数）、`.so` 级 TLS（ADR-053）、
//! `dlopen`/`dlsym`（3P5-3）。遇到不支持的重定位类型**如实报错**，绝不静默跳过。

#![allow(dead_code)]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64};
use boruix_std::{args_posix, println};

const PAGE: u64 = 4096;

// ---------- ELF64 ----------

#[derive(Debug, Clone, Copy)]
struct ElfHeader {
    e_type: u16,
    e_machine: u16,
    e_entry: u64,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
}

#[derive(Debug, Clone, Copy)]
struct Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

fn parse_header(b: &[u8]) -> Result<ElfHeader, String> {
    if b.len() < 64 {
        return Err("文件小于 ELF64 头".to_string());
    }
    if &b[0..4] != b"\x7fELF" {
        return Err("不是 ELF（魔数不符）".to_string());
    }
    // **ABI 不符要报具体项**（D5）：笼统的「不是 ELF64」会让人不知道是类别、字节序还是机器。
    if b[4] != 2 {
        return Err(alloc::format!("ABI 不符：ELF 类别 = {}（期望 2 = ELF64）", b[4]));
    }
    if b[5] != 1 {
        return Err(alloc::format!("ABI 不符：字节序 = {}（期望 1 = 小端）", b[5]));
    }
    let machine = rd_u16(b, 18);
    if machine != 62 {
        return Err(alloc::format!("ABI 不符：e_machine = {}（期望 62 = x86-64）", machine));
    }
    Ok(ElfHeader {
        e_type: rd_u16(b, 16),
        e_machine: rd_u16(b, 18),
        e_entry: rd_u64(b, 24),
        e_phoff: rd_u64(b, 32),
        e_phentsize: rd_u16(b, 54),
        e_phnum: rd_u16(b, 56),
    })
}

fn parse_phdrs(b: &[u8], h: &ElfHeader) -> Result<Vec<Phdr>, String> {
    if h.e_phentsize as usize != 56 {
        return Err("phentsize != 56".to_string());
    }
    let mut v = Vec::new();
    for i in 0..h.e_phnum as u64 {
        let off = (h.e_phoff + i * 56) as usize;
        if off + 56 > b.len() {
            return Err("程序头表越界".to_string());
        }
        v.push(Phdr {
            p_type: rd_u32(b, off),
            p_flags: rd_u32(b, off + 4),
            p_offset: rd_u64(b, off + 8),
            p_vaddr: rd_u64(b, off + 16),
            p_filesz: rd_u64(b, off + 32),
            p_memsz: rd_u64(b, off + 40),
        p_align: rd_u64(b, off + 48),
        });
    }
    Ok(v)
}

fn align_down(v: u64) -> u64 {
    v & !(PAGE - 1)
}

fn align_up(v: u64) -> u64 {
    (v + PAGE - 1) & !(PAGE - 1)
}

fn prot_of(flags: u32) -> u64 {
    let mut p = 0u64;
    if flags & 4 != 0 {
        p |= 1;
    }
    if flags & 2 != 0 {
        p |= 2;
    }
    if flags & 1 != 0 {
        p |= 4;
    }
    p
}

// ---------- 动态节 ----------

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_RELAENT: u64 = 9;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_JMPREL: u64 = 23;

const R_X86_64_64: u32 = 1;
const R_X86_64_COPY: u32 = 5;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_IRELATIVE: u32 = 37;
const R_X86_64_TPOFF64: u32 = 18;
const R_X86_64_DTPMOD64: u32 = 16;
const R_X86_64_DTPOFF64: u32 = 17;

/// 该 DT tag 的值是否为**虚拟地址**（装载后须加基址才能解引用）。
///
/// 非地址型（SIZE/ENT/NEEDED/COUNT/SONAME）是标量或字符串表偏移，**不得**加基址。
/// 这是 ELF 规范事实，集中在此单点（S15）。
/// 向上对齐到 `a`（a 必须是 2 的幂，且 >= 1）。
fn align_up_to(v: u64, a: u64) -> u64 {
    if a <= 1 { return v; }
    (v + a - 1) & !(a - 1)
}

/// TLS 分配游标：每个带 PT_TLS 的模块在装载时顺序领取 `tls_off`。
/// 单进程单次装载，故用静态变量而不加锁（与既有 OBJECTS 同风格）。
static mut TLS_CURSOR: u64 = 0;

fn is_dynamic_addr(tag: u64) -> bool {
    matches!(tag, 3 | 4 | 5 | 6 | 7 | 12 | 13 | 17 | 23 | 25 | 26 | 0x6ffffef5)
}

fn read_dynamic(dyn_va: u64, base: u64, min_va: u64) -> Vec<(u64, u64)> {
    let mut v = Vec::new();
    let mut p = dyn_va;
    loop {
        let tag = unsafe { *(p as *const u64) };
        let raw = unsafe { *((p + 8) as *const u64) };
        let val = if is_dynamic_addr(tag) {
            // **必须减去 min_va**：镜像映射在 `base` 对应 `min_va` 的位置，不是地址 0。
            // 用 `base + raw` 会让所有地址类条目整体偏出 min_va（实测 DT_STRTAB 得 0x101400318，
            // 而正确值是 0x101000318）⇒ 解引用即 SIGSEGV。
            base.wrapping_add(raw.wrapping_sub(min_va))
        } else {
            raw
        };
        v.push((tag, val));
        if tag == DT_NULL {
            break;
        }
        p += 16;
    }
    v
}

fn dyn_get(d: &[(u64, u64)], tag: u64) -> Option<u64> {
    d.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v)
}

/// 读 C 字符串（NUL 结尾）。
unsafe fn read_cstr(mut p: u64) -> String {
    let mut s = String::new();
    loop {
        let c = unsafe { *(p as *const u8) };
        if c == 0 {
            break;
        }
        s.push(c as char);
        p += 1;
        if s.len() > 4096 {
            break; // 防御：畸形镜像不该让我们无限读下去
        }
    }
    s
}

// ---------- 已装载对象 ----------

struct Object {
    path: String,
    base: u64,
    /// **镜像偏置** = `base - min_va`。动态表与重定位里出现的地址都是**虚拟地址**，
    /// 把它们换算成实际地址必须用 `bias + vaddr`，而不是 `base + vaddr`——
    /// 后者会整体偏出 min_va（实测 DT_STRTAB 得 0x101400318 而正确值 0x101000318）。
    bias: u64,
    /// 该对象的入口点（`e_entry` 换算成实际地址）。无 `e_entry` 时为 0。
    entry: u64,
    /// 整段映射的字节数（与 `mmap` 请求的 span 成对）。
    ///
    /// 必须在装载时记下：span 由 ELF 程序头算出，`dlclose` 时镜像早已不在手里，
    /// 事后无法再推；而 `munmap` 必须与 `mmap` 的地址与长度**严格成对**。
    map_len: u64,
    dyn_: Vec<(u64, u64)>,
    /// 该对象是否带 `PT_TLS`。
    ///
    /// 用于 ADR-053 的 **D4**：`dlopen` 一个带 TLS 的 `.so` 必须**如实拒绝**——
    /// initial-exec 的偏移必须在进程启动时确定，运行期追加会改变已有模块的偏移
    /// （已装载模块的 GOT 槽全部失效）。
    has_tls: bool,
    /// 该模块 TLS 块**距 TP 的偏移**（块首 = TP - tls_off），加载时顺序分配。
    tls_off: u64,
    /// TLS 块大小（已按对齐取整）。
    tls_size: u64,
    /// TLS 初始化镜像在镜像内的**实际地址**与其长度（来自 PT_TLS 的 p_vaddr/p_filesz）。
    tls_init: u64,
    tls_filesz: u64,
    /// dlopen 句柄 id（稳定标识，不随对象表增删而变）。
    ///
    /// 为什么不是「表下标 + 1」：dlclose 会把对象移出表，下标随之漂移；用稳定 id 才能让
    /// 旧句柄**明确失效**（查不到 ⇒ 报错），而不是**悄悄指向另一个对象**。
    handle: u64,
    /// 引用计数。
    ///
    /// - 大于 0：由 dlopen 装载且仍被引用；归零即摘除；
    /// - -1：**启动期**装载（主程序与其 DT_NEEDED 闭包）——永不卸载，
    ///   对它们的 dlclose 是合法的空操作。
    refs: i32,
    /// RTLD_NODELETE：置位时引用计数归零也**不摘除**对象。
    nodelete: bool,
    /// 可写段里**文件支持**的那段 vaddr 区间 `[lo, hi)`（`hi <= lo` 表示没有）。
    ///
    /// 只用于评估「可写段改用 COW 文件映射能省多少页」：这区间里**没被重定位写过**的页
    /// 才是能跨进程共享的部分。
    wfile_lo: u64,
    wfile_hi: u64,
}

impl Object {
    /// 该对象的 `.dynsym` 符号总数（经 DT_HASH 的 nchain）。
    fn nsyms(&self) -> usize {
        match dyn_get(&self.dyn_, DT_HASH) {
            Some(h) => unsafe { *((h + 4) as *const u32) as usize },
            None => 0,
        }
    }

    /// 取第 i 个动态符号的 (名字, st_value, st_shndx)。
    fn sym(&self, i: usize) -> Option<(String, u64, u16)> {
        let symtab = dyn_get(&self.dyn_, DT_SYMTAB)?;
        let strtab = dyn_get(&self.dyn_, DT_STRTAB)?;
        let s = symtab + (i as u64) * 24;
        let st_name = unsafe { *(s as *const u32) } as u64;
        let st_value = unsafe { *((s + 8) as *const u64) };
        let st_shndx = unsafe { *((s + 6) as *const u16) };
        let name = if st_name == 0 {
            String::new()
        } else {
            unsafe { read_cstr(strtab + st_name) }
        };
        Some((name, st_value, st_shndx))
    }
}

// ---------- 装载 ----------

/// 匿名映射 `[va, va+len)` 并把落在其中的**文件字节**搬进去（bss 由 mmap 的零页负责）。
///
/// 为什么按「跑」而不是按段：一页可能被两个段覆盖（GNU_RELRO、动态节…），
/// 所以必须遍历**所有段**找与这一段区间相交的部分，各搬各的。
fn map_anon_run(
    base: u64,
    va: u64,
    len: u64,
    fd: u64,
    loads: &[&Phdr],
    order: &[usize],
    min_va: u64,
    file_len: u64,
) -> Result<(), String> {
    if let Err(e) = boruix_std::libsys::mmap_fixed(va, len, 3) {
        return Err(alloc::format!("mmap_fixed(0x{:x},0x{:x}) 失败: {:?}", va, len, e));
    }
    // **拷贝缓冲是复用的 4 KiB**：不再依赖「整个文件在内存里」，字节按需 `pread`。
    let mut buf: Vec<u8> = Vec::new();
    buf.resize(4096, 0);
    for &idx in order.iter() {
        let ph = loads[idx];
        let _ = base;
        let seg_start = base + (ph.p_vaddr - min_va);
        let file_end = seg_start + ph.p_filesz;
        let lo = core::cmp::max(seg_start, va);
        let hi = core::cmp::min(file_end, va + len);
        let mut cur = lo;
        while cur < hi {
            let off = (cur - seg_start) as u64;
            let file_off = ph.p_offset + off;
            if file_off >= file_len {
                return Err("段内容越界".to_string());
            }
            let want = core::cmp::min(hi - cur, core::cmp::min(buf.len() as u64, file_len - file_off)) as usize;
            if want == 0 {
                return Err("段内容越界".to_string());
            }
            let n = boruix_std::libsys::pread(fd, &mut buf[..want], file_off)
                .map_err(|e| alloc::format!("pread(off=0x{:x}) 失败: {:?}", file_off, e))?;
            if n != want {
                return Err(alloc::format!("pread 短读（要 {} 得 {}）", want, n));
            }
            unsafe {
                core::ptr::copy_nonoverlapping(buf.as_ptr(), cur as *mut u8, want);
            }
            cur += want as u64;
        }
    }
    Ok(())
}
/// 只读「ELF 头 + 程序头」，其余字节一律按需 `pread`（**不再把整个文件读进堆**）。
///
/// 为什么改（2026-12-23）：此前 `read_to_end` 把整个 `.so` 读进 rtld 的堆再逐段拷贝——
/// 290 KB 的 `libboruixc.so` 就是 **290 KB 堆 + 一次全量拷贝**。而真正需要拷贝的只有
/// **可写段**：只读页直接文件映射（字节由内核页缓存供给），bss 一个字节都不用拷。
/// 现在堆上只有一个 4 KiB 头 + 一个 4 KiB 拷贝缓冲。
const HEAD_BYTES: usize = 4096;

fn read_head(fd: u64, path: &str) -> Result<(Vec<u8>, u64), String> {
    let file_len = boruix_std::libsys::lseek(fd, 0, 2)
        .map_err(|e| alloc::format!("lseek({}) 失败: {:?}", path, e))?;
    let mut head: Vec<u8> = Vec::new();
    head.resize(HEAD_BYTES, 0);
    let n = boruix_std::libsys::pread(fd, &mut head, 0)
        .map_err(|e| alloc::format!("pread({}) 失败: {:?}", path, e))?;
    head.truncate(n);
    if head.len() < 64 {
        return Err("ELF 头不足 64 字节".to_string());
    }
    // 程序头必须整段在已读部分里；不够就按 e_phoff + e_phnum*e_phentsize 再读一次。
    let need = {
        let h = parse_header(&head)?;
        (h.e_phoff as usize).saturating_add((h.e_phentsize as usize).saturating_mul(h.e_phnum as usize))
    };
    if head.len() < need {
        let want = core::cmp::min(need, file_len as usize);
        head.resize(want, 0);
        let n = boruix_std::libsys::pread(fd, &mut head, 0)
            .map_err(|e| alloc::format!("pread({}) 失败: {:?}", path, e))?;
        head.truncate(n);
        if head.len() < need {
            return Err(alloc::format!("程序头读不全（需 {} 字节，只读到 {}）", need, head.len()));
        }
    }
    Ok((head, file_len))
}

fn load_object(fd: u64, file_len: u64, head: &[u8], path: &str) -> Result<Object, String> {
    println!("[rtld-DIAG] load_object: {} ({} bytes, 头只读 {} 字节)", path, file_len, head.len());
    let h = parse_header(head)?;
    if h.e_machine != 62 {
        return Err("不是 x86-64".to_string());
    }
    let phdrs = parse_phdrs(head, &h)?;
    let loads: Vec<&Phdr> = phdrs.iter().filter(|p| p.p_type == 1).collect();
    if loads.is_empty() {
        return Err("没有 PT_LOAD".to_string());
    }
    let min_va = loads.iter().map(|p| align_down(p.p_vaddr)).min().unwrap();
    let max_va = loads.iter().map(|p| align_up(p.p_vaddr + p.p_memsz)).max().unwrap();
    // 页对齐后再作为请求长度：munmap 要求长度是 4KiB 整数倍，故这里算出的值
    // 必须同时用于 mmap 与 munmap，不能只在装载时算一次、卸载时另算一次。
    let span = align_up(max_va - min_va);
    // A2-2：探测基址后逐段固定映射；只读段直接从文件映射，跨进程共享物理页。
    let base = match boruix_std::libsys::mmap_prot(span, 3) {
        Ok(a) => a,
        Err(e) => return Err(alloc::format!("探测 span({}) 失败: {:?}", span, e)),
    };
    let _ = boruix_std::libsys::munmap(base, span);
    let fd = match boruix_std::libsys::open(
        path,
        boruix_std::libsys::OpenFlags::READ_ONLY,
        boruix_std::libsys::Permissions { readable: false, writable: false, executable: false, system_only: false },
    ) {
        Ok(f) => f,
        Err(e) => return Err(alloc::format!("open({}) 失败: {:?}", path, e)),
    };
    // ---- 按页规划：只读页走**文件映射**（跨进程共享物理帧），可写页匿名拷贝 ----
    //
    // 历史：曾因「一页可能被两个段共享」（GNU_RELRO、动态节、PIE 头部）三次失败，最后退成
    // 「整个 span 匿名映射 + 全量拷贝」。那样能跑，却**丢掉了动态库最要紧的那个收益**——
    // N 个进程装载同一个 .so 时各拷一份代码页。本次按**页**分类，两者兼得：
    //
    //   - 一页只要被任何**可写**段覆盖过 ⇒ 匿名私有（本来就该私有，各进程各一份）；
    //   - 一页完全落在**只读段**的文件字节内 ⇒ 文件映射（内核页缓存按 (inode, offset)
    //     持有物理帧，跨进程命中同一批 —— 内核 `sys_memory_map` 的文件分支就是这么实现的）。
    //
    // 每页只映射一次、权限取并集：旧代码的两条失败模式（漏页 → #PF；共享页权限冲突 →
    // #PF err=0x15）在「先分类、后映射」下不可能再出现。
    let mut order: Vec<usize> = (0..loads.len()).collect();
    order.sort_by_key(|&k| loads[k].p_vaddr);
    const PG: u64 = 4096;
    let npages = (span / PG) as usize;
    let image_pages = align_up(file_len);
    // 每页的规划结果：u64::MAX = 匿名；否则 = 该页在文件里的偏移。
    let mut p_off: Vec<u64> = Vec::new();
    let mut p_x: Vec<bool> = Vec::new();
    let mut p_w: Vec<bool> = Vec::new();
    for _ in 0..npages { p_off.push(u64::MAX); p_x.push(false); p_w.push(false); }
    // 第一遍：权限并集 + 「哪些页可写」（可写页永远不文件映射）。
    for &idx in order.iter() {
        let ph = loads[idx];
        let seg_start = ph.p_vaddr - min_va;
        let seg_end = seg_start + ph.p_memsz;
        let mut a = align_down(seg_start);
        while a < seg_end {
            let k = (a / PG) as usize;
            if k < npages {
                if ph.p_flags & 1 != 0 { p_x[k] = true; }
                if ph.p_flags & 2 != 0 { p_w[k] = true; }
            }
            a += PG;
        }
    }
    // 第二遍：给「只读且整页有文件字节」的页定文件偏移；两段算出不一致时退回匿名。
    for &idx in order.iter() {
        let ph = loads[idx];
        let seg_start = ph.p_vaddr - min_va;
        let seg_end = seg_start + ph.p_memsz;
        let file_end = seg_start + ph.p_filesz;
        let mut a = align_down(seg_start);
        while a < seg_end {
            let k = (a / PG) as usize;
            if k < npages && !p_w[k] {
                // 文件映射的三个前提：页起点落在本段内、本页被覆盖到的部分都在 filesz 内、
                // 偏移 4KiB 对齐且这页的字节确实在文件里。任何一条不满足就走匿名。
                let hi = core::cmp::min(a + PG, seg_end);
                let ok = a >= seg_start && hi <= file_end;
                if ok {
                    let cand = ph.p_offset.wrapping_add(a - seg_start);
                    if cand % PG == 0 && cand + PG <= image_pages {
                        if p_off[k] == u64::MAX {
                            p_off[k] = cand;
                        } else if p_off[k] != cand {
                            p_off[k] = u64::MAX; // 两段对同一页给了不同的文件位置 ⇒ 不敢映射
                        }
                    }
                }
            }
            a += PG;
        }
    }
    // 逐「跑」（连续同类页）落映射。
    let mut n_file = 0usize;
    let mut n_anon = 0usize;
    let mut file_bytes = 0u64;
    let mut anon_bytes = 0u64;
    let mut k = 0usize;
    while k < npages {
        let is_file = p_off[k] != u64::MAX;
        let mut k2 = k + 1;
        if is_file {
            while k2 < npages
                && p_off[k2] == p_off[k] + ((k2 - k) as u64) * PG
                && p_x[k2] == p_x[k]
            {
                k2 += 1;
            }
        } else {
            while k2 < npages && p_off[k2] == u64::MAX && p_x[k2] == p_x[k] {
                k2 += 1;
            }
        }
        let va = base + (k as u64) * PG;
        let len = ((k2 - k) as u64) * PG;
        // **写位不能漏**：可写页是匿名私有，收紧权限时必须保留 PROT_WRITE，
        // 否则 .got/.data 一写就 #PF（重定位全在这上面）。
        let final_prot = 1u64
            | if p_w[k] { 2 } else { 0 }
            | if p_x[k] { 4 } else { 0 };
        if is_file {
            match boruix_std::libsys::mmap_file_fixed(fd, p_off[k], len, final_prot, va) {
                Ok(_) => {
                    n_file += 1;
                    file_bytes += len;
                }
                Err(_) => {
                    // 文件映射失败就退回匿名拷贝：功能优先，不因为一个优化把库装载弄挂。
                    // 失败的次数会打出来——「优化没生效」必须是可观测的，不能静默退回。
                    n_file += 0;
                    n_anon += 1;
                    anon_bytes += len;
                    if let Err(e) = map_anon_run(base, va, len, fd, &loads, &order, min_va, file_len) {
                        let _ = boruix_std::libsys::close(fd);
                        return Err(e);
                    }
                    if final_prot != 3 {
                        if let Err(e) = boruix_std::libsys::mprotect(va, len, final_prot) {
                            let _ = boruix_std::libsys::close(fd);
                            return Err(alloc::format!("mprotect(0x{:x},prot={}) 失败: {:?}", va, final_prot, e));
                        }
                    }
                }
            }
        } else {
            n_anon += 1;
            anon_bytes += len;
            if let Err(e) = map_anon_run(base, va, len, fd, &loads, &order, min_va, file_len) {
                let _ = boruix_std::libsys::close(fd);
                return Err(e);
            }
            if final_prot != 3 {
                if let Err(e) = boruix_std::libsys::mprotect(va, len, final_prot) {
                    let _ = boruix_std::libsys::close(fd);
                    return Err(alloc::format!("mprotect(0x{:x},prot={}) 失败: {:?}", va, final_prot, e));
                }
            }
        }
        k = k2;
    }
    println!(
        "[rtld-DIAG] 映射完成：文件映射 {} 跑/{} 字节（跨进程共享），匿名 {} 跑/{} 字节（私有）",
        n_file, file_bytes, n_anon, anon_bytes
    );
    // **拷贝自检**（2026-12-23）：逐段把「内存里的字节」与「从文件读到的映像字节」比一遍，
    // 只报第一处不一致。文件映射与匿名拷贝两条路都在它的覆盖下。
    for &idx in order.iter() {
        let ph = loads[idx];
        let n = ph.p_filesz as usize;
        if n == 0 {
            continue;
        }
        let seg_va = base + (ph.p_vaddr - min_va);
        // 自检的「映像一侧」也按需读：复用同一块 4 KiB 缓冲，避免为了比对再把整文件读进来。
        let mut cmp: Vec<u8> = Vec::new();
        cmp.resize(n, 0);
        let got = boruix_std::libsys::pread(fd, &mut cmp, ph.p_offset)
            .map_err(|e| alloc::format!("自检 pread 失败: {:?}", e))?;
        if got != n {
            return Err(alloc::format!("自检短读（要 {} 得 {}）", n, got));
        }
        let src = &cmp[..];
        let dst = unsafe { core::slice::from_raw_parts(seg_va as *const u8, n) };
        let mut bad = usize::MAX;
        for kk in 0..n {
            if src[kk] != dst[kk] {
                bad = kk;
                break;
            }
        }
        if bad == usize::MAX {
            println!("[rtld-DIAG] 自检段 vaddr=0x{:x} filesz=0x{:x} 与映像一致", ph.p_vaddr, ph.p_filesz);
        } else {
            println!(
                "[rtld-DIAG] 自检段 vaddr=0x{:x} filesz=0x{:x} **不一致** @+0x{:x}: file=0x{:02x} mem=0x{:02x}",
                ph.p_vaddr, ph.p_filesz, bad, src[bad], dst[bad]
            );
        }
    }
    let _ = boruix_std::libsys::close(fd);

    println!("[rtld-DIAG] {} segments mapped, base=0x{:x}", order.len(), base);
    let _ = boruix_std::libsys::close(fd);

    // 权限收紧已并入上面的映射循环（用同一组边界）。
    let dyn_va = phdrs
        .iter()
        .find(|p| p.p_type == 2)
        .map(|p| base + (p.p_vaddr - min_va));
    let dyn_ = match dyn_va {
        Some(v) => read_dynamic(v, base, min_va),
        None => Vec::new(),
    };
    println!("[rtld-DIAG] {} dyn entries for {}", dyn_.len(), path);
    Ok(Object {
        path: path.to_string(),
        base,
        bias: base.wrapping_sub(min_va),
        entry: {
            let e = rd_u64(head, 24);
            if e == 0 { 0 } else { base.wrapping_add(e.wrapping_sub(min_va)) }
        },
        map_len: span,
        dyn_,
        has_tls: phdrs.iter().any(|p| p.p_type == 7),
        tls_off: {
            // 顺序分配：每个模块的块紧放在前一个之下（块首 = TP - tls_off）。
            let tls_seg = phdrs.iter().find(|p| p.p_type == 7);
            match tls_seg {
                Some(s) => {
                    let align = core::cmp::max(s.p_align, 16);
                    let size = align_up_to(s.p_memsz, align);
                    let off = unsafe { TLS_CURSOR + size };
                    unsafe { TLS_CURSOR = off };
                    off
                }
                None => 0,
            }
        },
        tls_size: phdrs
            .iter()
            .find(|p| p.p_type == 7)
            .map(|s| align_up_to(s.p_memsz, core::cmp::max(s.p_align, 16)))
            .unwrap_or(0),
        tls_init: phdrs
            .iter()
            .find(|p| p.p_type == 7)
            .map(|s| base + (s.p_vaddr - min_va))
            .unwrap_or(0),
        tls_filesz: phdrs.iter().find(|p| p.p_type == 7).map(|s| s.p_filesz).unwrap_or(0),
        // 句柄与引用计数由调用方决定：启动期装载给 -1（永久），dlopen 给 1。
        handle: 0,
        refs: 0,
        nodelete: false,
        wfile_lo: {
            let mut lo = u64::MAX;
            let mut any = false;
            for p in loads.iter() {
                if p.p_flags & 2 != 0 && p.p_filesz > 0 {
                    lo = core::cmp::min(lo, align_down(p.p_vaddr));
                    any = true;
                }
            }
            if any { lo } else { u64::MAX }
        },
        wfile_hi: {
            let mut hi = 0u64;
            for p in loads.iter() {
                if p.p_flags & 2 != 0 && p.p_filesz > 0 {
                    hi = core::cmp::max(hi, align_up(p.p_vaddr + p.p_filesz));
                }
            }
            hi
        },
    })
}

/// 查找共享库：**程序目录优先，其次系统目录**（Windows DLL 搜索语义）。
///
/// 顺序：
///   1. `{程序目录}/{name}` —— 程序**自带的**库（可私有化版本、可随程序分发）；
///   2. `/libraries/{name}` —— **系统附带**的公共库（全系统一套，统一升级）。
///
/// 为什么程序目录优先：这是「同一个程序带不同版本库就能跑不同版本」的前提。
/// 反过来（系统优先）会让程序自带的库永远用不上，私有化就无从谈起。
///
/// 诚实边界：本函数**只查这两个位置**，没有 `LD_LIBRARY_PATH` 之类的环境覆盖，
/// 也没有 Windows 那种「System32 → 已加载模块」的多级回退。要扩展应在此单点加。
fn find_library(name: &str, dir: &str) -> Option<String> {
    let own = alloc::format!("{}/{}", dir, name);
    if boruix_std::libsys::stat(&own).is_ok() {
        return Some(own);
    }
    let sys = alloc::format!("/libraries/{}", name);
    if boruix_std::libsys::stat(&sys).is_ok() {
        return Some(sys);
    }
    None
}

/// 打开、读头、装载、关文件——**装载一个路径的唯一入口**。
///
/// 把「open + read_head + load_object + close」收在一处：三处调用（主程序、依赖、dlopen）
/// 任何一处忘了关 fd 就是泄漏，忘了读头就是空指针。
fn load_path(path: &str) -> Result<Object, String> {
    let fd = boruix_std::libsys::open(
        path,
        boruix_std::libsys::OpenFlags::READ_ONLY,
        boruix_std::libsys::Permissions { readable: false, writable: false, executable: false, system_only: false },
    )
    .map_err(|e| alloc::format!("open({}) 失败: {:?}", path, e))?;
    let r = (|| {
        let (head, file_len) = read_head(fd, path)?;
        load_object(fd, file_len, &head, path)
    })();
    let _ = boruix_std::libsys::close(fd);
    r
}
/// 递归装载（广度优先）：返回全部对象，第 0 个是主对象。
fn load_closure(main_path: &str) -> Result<Vec<Object>, String> {
    let dir = match main_path.rfind('/') {
        Some(i) => &main_path[..i],
        None => ".",
    };
    let mut objs: Vec<Object> = Vec::new();
    objs.push(load_path(main_path)?);
    let mut i = 0usize;
    while i < objs.len() {
        // 收集本对象的 DT_NEEDED（值是指向 STRTAB 的偏移，故须经该对象的 STRTAB 解读）。
        let mut wanted: Vec<String> = Vec::new();
        let strtab = dyn_get(&objs[i].dyn_, DT_STRTAB);
        for (t, v) in &objs[i].dyn_ {
            if *t == DT_NEEDED {
                if let Some(st) = strtab {
                    wanted.push(unsafe { read_cstr(st + *v) });
                }
            }
        }
        for name in wanted {
            if objs.iter().any(|o| o.path.ends_with(&name)) {
                continue; // 已装载（按文件名去重，够本阶段用）
            }
            let Some(full) = find_library(&name, dir) else {
                // **报出查找过的路径**（D5）：只说「找不到」会让使用者不知道往哪放。
                // 顺序即语义（程序目录优先、其次系统目录），所以按同样顺序列出。
                return Err(alloc::format!(
                    "找不到依赖库 {}（已查找：{}/{}、/libraries/{}）",
                    name, dir, name, name
                ));
            };
            println!("[rtld] 装载依赖 {} -> {}", name, full);
            objs.push(load_path(&full)?);
        }
        i += 1;
    }
    Ok(objs)
}

/// 全局作用域符号解析：返回**绝对地址**（主对象优先，其后按装载顺序）。
///
/// `st_shndx == 0` 表示**未定义**（引用），不算定义——这一条是正确性的关键：
/// 若不排除，引用方自己的 UND 符号会先被命中，拿到的是 0 或错值。
fn resolve(objs: &[Object], name: &str) -> Option<u64> {
    // 符号解析**读**对象表：并发 dlopen 正在追加对象时必须串行。锁按持有线程可重入，
    // 所以 `dlopen` 内部（已持锁）调到这里不会自死锁。
    let _g = TableGuard::new();
    // **内置表优先**：`dlopen`/`dlsym`/`dlerror` 由 rtld 自己提供（3P5-3）。
    if let Some(a) = builtin_symbol(name) {
        return Some(a);
    }
    for o in objs.iter() {
        for si in 1..o.nsyms() {
            if let Some((n, val, shndx)) = o.sym(si) {
                if shndx != 0 && n == name {
                    return Some(o.base + val);
                }
            }
        }
    }
    None
}

/// 应用一段重定位表（.rela.dyn 或 .rela.plt）。
/// TLS 重定位写过的槽（**仅诊断用**）：用来发现「同一 GOT 槽被后续重定位覆盖」。
static mut TLS_SLOTS: [u64; 8] = [0; 8];
static mut TLS_N: usize = 0;

fn tls_note(slot: u64) {
    unsafe {
        if TLS_N < 8 {
            TLS_SLOTS[TLS_N] = slot;
            TLS_N += 1;
        }
    }
}

fn tls_overwritten(slot: u64) -> bool {
    unsafe { TLS_SLOTS[..TLS_N.min(8)].iter().any(|&s| s == slot) }
}

/// 重定位**写过的对象内页号**位图（诊断用，1100 页以内）。
///
/// 用途：把「可写段改用 COW 文件映射能省多少」从推断变成数字——`未写过的可写文件页` 才是
/// 能跨进程共享的那部分。`.got`/`.data.rel.ro` 只要被写，COW 就会立刻破掉。
const WTP_MAX_PAGES: usize = 1100;
static mut WTP_BITS: [u64; (WTP_MAX_PAGES + 63) / 64] = [0; (WTP_MAX_PAGES + 63) / 64];

fn wtp_note(r_offset: u64) {
    let pg = (r_offset / 4096) as usize;
    if pg < WTP_MAX_PAGES {
        unsafe {
            let p = core::ptr::addr_of_mut!(WTP_BITS);
            (*p)[pg / 64] |= 1u64 << (pg % 64);
        }
    }
}

/// 打印重定位写过的页号 + 给定区间里有多少页**没被写过**。
fn wtp_report(lo: u64, hi: u64) {
    unsafe {
        let p = core::ptr::addr_of_mut!(WTP_BITS);
        let mut written: Vec<u64> = Vec::new();
        for pg in 0..WTP_MAX_PAGES {
            if (*p)[pg / 64] & (1u64 << (pg % 64)) != 0 {
                written.push((pg as u64) * 4096);
            }
        }
        let lo_pg = lo / 4096;
        let hi_pg = (hi + 4095) / 4096;
        let mut total = 0u64;
        let mut untouch = 0u64;
        let mut q = lo_pg;
        while q < hi_pg {
            total += 1;
            if (*p)[(q as usize) / 64] & (1u64 << (q % 64)) == 0 {
                untouch += 1;
            }
            q += 1;
        }
        println!(
            "[rtld-DIAG] 重定位写过 {} 个不同页；可写文件区间 [0x{:x},0x{:x}) 共 {} 页，其中**没被写过**的 {} 页（这才是 COW 文件映射能省的上限）",
            written.len(),
            lo,
            hi,
            total,
            untouch
        );
    }
}
fn apply_range(obj: &Object, objs: &[Object], rela: u64, relasz: u64) -> Result<usize, String> {
    let relaent = dyn_get(&obj.dyn_, DT_RELAENT).unwrap_or(24);
    if relaent != 24 {
        return Err("RELAENT != 24".to_string());
    }
    let symtab = dyn_get(&obj.dyn_, DT_SYMTAB).unwrap_or(0);
    let strtab = dyn_get(&obj.dyn_, DT_STRTAB).unwrap_or(0);
    let mut n = 0usize;
    let mut off = 0u64;
    while off + 24 <= relasz {
        let e = rela + off;
        let r_offset = unsafe { *(e as *const u64) };
        let r_info = unsafe { *((e + 8) as *const u64) };
        let r_addend = unsafe { *((e + 16) as *const u64) };
        let r_type = (r_info & 0xffff_ffff) as u32;
        wtp_note(r_offset);
        let r_sym = (r_info >> 32) as usize;
        match r_type {
            R_X86_64_RELATIVE => {
                if tls_overwritten(r_offset) {
                    println!("[rtld] OVERWRITE relative slot=0x{:x}", r_offset);
                }
                unsafe { *((obj.bias + r_offset) as *mut u64) = obj.bias.wrapping_add(r_addend) };
                n += 1;
            }
            // 绝对地址：S + A（符号地址 + 加数）。
            R_X86_64_64 => {
                let s = symtab + (r_sym as u64) * 24;
                let st_name = unsafe { *(s as *const u32) } as u64;
                let name = unsafe { read_cstr(strtab + st_name) };
                let Some(addr) = resolve(objs, &name) else {
                    return Err(alloc::format!("未定义符号 {}", name));
                };
                unsafe { *((obj.bias + r_offset) as *mut u64) = addr.wrapping_add(r_addend) };
                n += 1;
            }
            // 拷贝重定位：把定义方那份数据拷进本对象的 .bss 槽（大小取 st_size）。
            // 典型来源：共享库里被导出、主程序里同名未初始化的全局变量。
            R_X86_64_COPY => {
                let s = symtab + (r_sym as u64) * 24;
                let st_name = unsafe { *(s as *const u32) } as u64;
                let st_size = unsafe { *((s + 16) as *const u64) };
                let name = unsafe { read_cstr(strtab + st_name) };
                let Some(addr) = resolve(objs, &name) else {
                    return Err(alloc::format!("未定义符号 {}", name));
                };
                if st_size > 0 {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            addr as *const u8,
                            (obj.bias + r_offset) as *mut u8,
                            st_size as usize,
                        )
                    };
                }
                n += 1;
            }
            // 间接相对：调用 (base + A) 处的解析函数，把返回值写回。
            // 用于 ifunc（同一符号按运行时条件选实现）。
            // **初始执行模型 TLS**：写入「符号偏移 − tls_off」（负数，相对 TP）。
            R_X86_64_TPOFF64 => {
                tls_note(r_offset);
                // 纯诊断：打印每次 TLS 重定位的落点与值（不改变任何语义）。
                {
                    let s0 = symtab + (r_sym as u64) * 24;
                    let sv = unsafe { *((s0 + 8) as *const u64) };
                    println!(
                        "[rtld] TLS-RELOC tpoff64 slot=0x{:x} symval=0x{:x} tls_off=0x{:x} -> 0x{:x}",
                        r_offset, sv, obj.tls_off, sv.wrapping_sub(obj.tls_off)
                    );
                }
                let s = symtab + (r_sym as u64) * 24;
                let st_value = unsafe { *((s + 8) as *const u64) };
                let v = (st_value as i64).wrapping_sub(obj.tls_off as i64) as u64;
                unsafe { *((obj.bias + r_offset) as *mut u64) = v };
                n += 1;
            }
            // 一般动态模型：`DTPMOD64` 写模块号，`DTPOFF64` 写符号在块内的偏移。
            R_X86_64_DTPMOD64 => {
                unsafe { *((obj.bias + r_offset) as *mut u64) = 1 };
                n += 1;
            }
            R_X86_64_DTPOFF64 => {
                let s = symtab + (r_sym as u64) * 24;
                let st_value = unsafe { *((s + 8) as *const u64) };
                unsafe { *((obj.bias + r_offset) as *mut u64) = st_value };
                n += 1;
            }
            R_X86_64_IRELATIVE => {
                let f: extern "C" fn() -> u64 = unsafe { core::mem::transmute(obj.bias + r_addend) };
                let v = f();
                unsafe { *((obj.bias + r_offset) as *mut u64) = v };
                n += 1;
            }
            R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT => {
                // 取符号名 → 在全局作用域里找定义 → 写实际地址。
                let s = symtab + (r_sym as u64) * 24;
                let st_name = unsafe { *(s as *const u32) } as u64;
                let name = unsafe { read_cstr(strtab + st_name) };
                let Some(addr) = resolve(objs, &name) else {
                    return Err(alloc::format!("未定义符号 {}", name));
                };
                unsafe { *((obj.bias + r_offset) as *mut u64) = addr };
                n += 1;
            }
            other => {
                return Err(alloc::format!(
                    "不支持的重定位类型 {} @ 0x{:x}（未静默跳过）",
                    other, r_offset
                ));
            }
        }
        off += 24;
    }
    Ok(n)
}

/// 为所有带 `PT_TLS` 的模块建立 TLS 块，并把 `fs_base` 指向 TP。
///
/// 布局（x86-64 initial-exec 约定）：各模块的块**位于 TP 之下**，块首 = `TP - tls_off`。
/// `TPOFF64` 重定位写入的就是「符号在其块内的偏移 − tls_off」（负数）。
fn setup_tls(objs: &[Object]) -> Result<(), String> {
    let total = unsafe { TLS_CURSOR };
    if total == 0 {
        return Ok(()); // 没有模块用 TLS
    }
    // TCB 在 TP **之上**，各模块的块在 TP **之下**（SysV x86-64 约定）。
    //
    // TP 之下再往低地址留 `TLS_SURPLUS`：运行期 `dlopen` 一个带 `PT_TLS` 的 `.so` 时，
    // 它的块从这块余量里往下领（`tls_off` 变大），**已有模块的偏移不变** —— 这是
    // initial-exec 下唯一能安全扩容的做法（偏移写死在 GOT 里，一改就全废）。
    const SLACK: u64 = 64;
    let max = align_up_to(total + TLS_SURPLUS, 64);
    let area = align_up_to(max + SLACK, 4096);
    let base = match boruix_std::libsys::mmap_prot(area, 3) {
        Ok(a) => a,
        Err(e) => return Err(alloc::format!("TLS 区分配({}) 失败: {:?}", area, e)),
    };
    let tp = base + max;
    unsafe {
        TLS_MAX = max;
        TLS_TP = tp;
    }
    // **TCB 自指针（不可省）**：x86-64 的 TCB 头 3 个 8 字节是 [0]=自身指针、[8]=DTV、
    // [16]=自身指针（自指段）。编译器为 initial-exec 生成的是「取线程指针再加减偏移」：
    //
    //     movq sym@GOTTPOFF(%rip), %rcx   # rcx = TPOFF（负数）
    //     movq %fs:0x0, %rax              # rax = *(TP)  —— **读的是内存，不是 MSR**
    //     addq %rcx, %rax                 # rax = TP + TPOFF
    //     movl (%rax), %eax
    //
    // 所以 `*(TP)` 必须是 **TP 自己**。不写它，`*(TP)` 读到的就是 0，rax 变成 0+TPOFF
    // = 负地址，`movl (%rax),%eax` 直接 #PF —— 实测 `fault_addr=0xffff...fff0`（即 -16）、
    // `err=0x4`，看着像「TLS 块没建」，其实是 TCB 头没写。
    unsafe {
        core::ptr::write_volatile(tp as *mut u64, tp);
        core::ptr::write_volatile((tp + 8) as *mut u64, 0);
        core::ptr::write_volatile((tp + 16) as *mut u64, tp);
    }
    for o in objs {
        if o.tls_off == 0 {
            continue;
        }
        let dst = tp - o.tls_off;
        if o.tls_filesz > 0 {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    o.tls_init as *const u8,
                    dst as *mut u8,
                    o.tls_filesz as usize,
                )
            };
        }
        let rest = (o.tls_size - o.tls_filesz) as usize;
        if rest > 0 {
            unsafe { core::ptr::write_bytes((dst + o.tls_filesz) as *mut u8, 0, rest) };
        }
    }
    if let Err(e) = boruix_std::libsys::set_fs_base(tp) {
        return Err(alloc::format!("set_fs_base(0x{:x}) 失败: {:?}", tp, e));
    }
    println!("[rtld] TLS: {} 字节，TP=0x{:x}", total, tp);

    // ---- 把「派生线程怎么建块」交给 libc ----
    //
    // 内核给新线程的 fs_base 取自**主镜像**的 PT_TLS；动态程序的主镜像自己没有 PT_TLS
    // （块在各 .so 里），所以新线程起来时 fs_base == 0，一碰 __thread 就 #PF。
    // 修法在用户态：把布局留给 rtld（它才知道），把「建块动作」的**函数地址**写进 libc 的
    // `__boruix_tls_ops[0]`，libc 的线程引导先调它再进线程体。
    //
    // 为什么用「查找目标对象 + 写内存」而不是共享数据符号：数据符号要靠符号插入生效，
    // 而 -shared 下取址是否真的走 GOT 是编译器/链接器的自由。显式写入没有隐含假设。
    for o in objs {
        if o.tls_off != 0 {
            push_tls_desc(o.tls_off, o.tls_size, o.tls_filesz, o.tls_init);
        }
    }
    unsafe { TLS_TOTAL = total }
    let desc_n = unsafe { TLS_DESC_N };
    match find_defined(objs, "__boruix_tls_ops") {
        Some(a) => unsafe {
            let p = a as *mut u64;
            core::ptr::write_volatile(p, tls_thread_build as *const () as u64);
            core::ptr::write_volatile(p.add(1), total);
            println!("[rtld] 派生线程 TLS：已注入 ops=0x{:x}（{} 个模块，共 {} 字节）", a, desc_n, total);
        },
        None => println!("[rtld] 提示：本程序未提供 __boruix_tls_ops，派生线程不会自动建 TLS"),
    }
    Ok(())
}

fn relocate_all(objs: &[Object]) -> Result<usize, String> {
    let mut total = 0usize;
    for o in objs {
        // 每对象清一次「写过的页」位图：r_offset 是**对象内相对地址**，不同对象的同名页号会撞，
        // 不区分就会把别人的写记到本对象头上（评估 COW 收益时那会得出错误结论）。
        unsafe {
            let p = core::ptr::addr_of_mut!(WTP_BITS);
            for w in (*p).iter_mut() {
                *w = 0;
            }
        }
        if let (Some(rela), Some(sz)) = (dyn_get(&o.dyn_, DT_RELA), dyn_get(&o.dyn_, DT_RELASZ)) {
            total += apply_range(o, objs, rela, sz)?;
        }
        if let (Some(jmprel), Some(sz)) =
            (dyn_get(&o.dyn_, DT_JMPREL), dyn_get(&o.dyn_, DT_PLTRELSZ))
        {
            total += apply_range(o, objs, jmprel, sz)?;
        }
        if o.wfile_hi > o.wfile_lo {
            wtp_report(o.wfile_lo, o.wfile_hi);
        }
    }
    Ok(total)
}

// ---------- 运行期装载 API（3P5-3：dlopen/dlsym）----------
//
// 由 **rtld 自己**提供（不是 libc）：这些调用需要 rtld 的装载器状态（已装载对象表）。
// 被装载程序里的 `UND dlopen` 经 `resolve` 的**内置表**解析到这里。

// ---------- 对象表的并发保护 ----------
//
// ## 并发假设（如实声明，2026-12-24）
//
// rtld 的装载状态（`OBJECTS` 等）是**进程级共享**的可变状态，而 rtld 的代码是跑在
// **被装载程序的线程**里的——所以「rtld 单线程」这个前提只在程序不派生线程时成立。
// 一旦程序有多个线程同时调 `dlopen`/`dlclose`/`dlsym`，旧实现就是**裸 static mut 无保护**
// 的并发写：轻则符号表错乱，重则 `Vec` 重分配时读到已释放的堆块。
//
// 现在的规则：
//
// | API | 可并发？ | 说明 |
// |---|---|---|
// | `dlopen` / `dlclose` / `dlsym` | **是** | 由表锁串行化 |
// | `dlerror` | 是（但语义是进程级）| 返回指向**共享**缓冲的指针，POSIX 本就是「最近一次错误」 |
//
// 两个实现要点：
//
// 1. **按持有线程可重入**：`dlopen` 内部要解析符号，解析要读表（同一线程）——普通互斥锁
//    在这里必然自死锁。故锁记住持有者 tid，同一线程重入只加深计数。
// 2. **自旋 + 让出 CPU**：临界区可能很长（`dlopen` 要读文件、mmap、重定位），所以等待方
//    `yield_now`，不纯忙等把别的线程饿死。
struct TableLock {
    /// 持有者 tid（`| 1`：0 表示空闲，故最低位恒为 1）。
    owner: AtomicU64,
    /// 重入深度。
    depth: AtomicU32,
}

impl TableLock {
    const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
            depth: AtomicU32::new(0),
        }
    }

    fn me() -> u64 {
        // tid 为 0 只可能出现在内核上下文；用户态线程 tid 从 1 起。
        boruix_std::libsys::gettid().unwrap_or(0) | 1
    }

    fn lock(&self) {
        use core::sync::atomic::Ordering;
        let me = Self::me();
        if self.owner.load(Ordering::Acquire) == me {
            self.depth.fetch_add(1, Ordering::Relaxed);
            return;
        }
        loop {
            if self
                .owner
                .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                self.depth.store(1, Ordering::Relaxed);
                return;
            }
            // 让出 CPU：临界区里有文件 I/O 与 mmap，纯忙等会把持有者饿到超时片尾。
            let _ = boruix_std::libsys::yield_now();
        }
    }

    fn unlock(&self) {
        use core::sync::atomic::Ordering;
        let me = Self::me();
        if self.owner.load(Ordering::Relaxed) != me {
            return; // 非持有者调用：不该发生，但绝不让它破坏计数
        }
        if self.depth.fetch_sub(1, Ordering::Relaxed) == 1 {
            self.owner.store(0, Ordering::Release);
        }
    }
}

static TABLE_LOCK: TableLock = TableLock::new();

/// RAII 守卫（离开作用域自动解锁，含所有提前 `return` 的失败路径）。
struct TableGuard;

impl TableGuard {
    fn new() -> Self {
        TABLE_LOCK.lock();
        Self
    }
}

impl Drop for TableGuard {
    fn drop(&mut self) {
        TABLE_LOCK.unlock();
    }
}
/// 已装载对象表。
///
/// **前提（如实声明）**：rtld 目前单线程运行，故不加锁。若将来 rtld 引入并发装载，
/// 这里必须换成带锁的容器。
static mut OBJECTS: Vec<Object> = Vec::new();
/// 最近一次错误的描述（`dlerror` 的返回值）。
static mut LAST_ERR: Option<String> = None;
/// dlerror 返回的 **C 串缓冲**（末尾带 NUL）。
///
/// **为什么必须有它**：Rust 的 String / Vec<u8> **不保证**末尾有 NUL，把
/// String::as_ptr() 直接交给 C 的 %s 会**读越界**。机内实测（2026-10）：
/// err=dlclose: 句柄非法3p/libadd.s ——错误串后面粘着无关的路径片段，
/// 正是「缓冲区后面恰好跟着别的数据」。故这里显式补 NUL 再返回。
static mut LAST_ERR_C: Vec<u8> = Vec::new();

fn set_err(msg: &str) {
    unsafe { LAST_ERR = Some(msg.to_string()) };
}

/// dlopen 旗标（取值与 glibc 一致；编译期常量，无 ABI 含义）。
const RTLD_LAZY: i32 = 0x00001;
const RTLD_NOW: i32 = 0x00002;
const RTLD_NOLOAD: i32 = 0x00004;
const RTLD_GLOBAL: i32 = 0x00100;
const RTLD_NODELETE: i32 = 0x01000;

/// 句柄 id 分配器（从 1 起；0 保留为「空句柄」）。
static mut NEXT_HANDLE: u64 = 1;

fn next_handle() -> u64 {
    unsafe {
        let p = core::ptr::addr_of_mut!(NEXT_HANDLE);
        let h = *p;
        *p = h + 1;
        h
    }
}

/// 该对象声明的 `DT_NEEDED`（裸库名）。
fn collect_needed(o: &Object) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let Some(strtab) = dyn_get(&o.dyn_, DT_STRTAB) else {
        return out;
    };
    for (t, v) in &o.dyn_ {
        if *t == DT_NEEDED {
            out.push(unsafe { read_cstr(strtab + *v) });
        }
    }
    out
}

/// 路径所在目录（无 `/` 时按当前目录）。依赖库按**依赖者所在目录**继续找。
fn parent_dir(path: &str) -> String {
    match path.rfind('/') {
        Some(i) => path[..i].to_string(),
        None => ".".to_string(),
    }
}

/// 把下标 `from` 之后新加的对象全部摘除并归还映射（**失败路径专用**）。
fn unload_added_from(from: usize) {
    let objs = unsafe { &mut *core::ptr::addr_of_mut!(OBJECTS) };
    while objs.len() > from {
        if let Some(o) = objs.pop() {
            let _ = boruix_std::libsys::munmap(o.base, o.map_len);
        }
    }
}

/// 把一个运行期新装的对象装进 TLS 预留余量（`TP` 不变，主线程立刻可访问）。
fn install_runtime_tls(o: &Object) -> Result<(), String> {
    let tp = match runtime_tls_area(o.tls_off) {
        Some(t) => t,
        None => return Err("建立 TLS 区失败（mmap 或 set_fs_base）".to_string()),
    };
    let max = unsafe { TLS_MAX };
    if o.tls_off == 0 || o.tls_off > max {
        return Err(alloc::format!(
            "需要 {} 字节，超出启动期预留的 {} 字节（TLS_SURPLUS={}）",
            o.tls_off, max, TLS_SURPLUS
        ));
    }
    let dst = tp - o.tls_off;
    if o.tls_filesz > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(o.tls_init as *const u8, dst as *mut u8, o.tls_filesz as usize)
        };
    }
    if o.tls_size > o.tls_filesz {
        unsafe {
            core::ptr::write_bytes(
                (dst + o.tls_filesz) as *mut u8,
                0,
                (o.tls_size - o.tls_filesz) as usize,
            )
        };
    }
    push_tls_desc(o.tls_off, o.tls_size, o.tls_filesz, o.tls_init);
    unsafe { TLS_TOTAL = o.tls_off };
    println!(
        "[rtld] dlopen: {} 的 TLS 已装入余量（tls_off=0x{:x}，TP=0x{:x} 不变）",
        o.path, o.tls_off, tp
    );
    Ok(())
}

/// 装载 `root_path` 及其 `DT_NEEDED` 闭包（BFS，按路径尾段去重），返回 root 的句柄。
///
/// 引用计数按**依赖边**记账：
///   - 已在表里的对象**复用**，`refs += 1`（启动期对象 `refs = -1`，代表永不卸载，不碰）；
///   - 新装的对象 `refs` 从 1 起（这一条依赖边持有一次）；
///   - 任何一步失败就整体回滚（新装的全部摘除并归还映射）。
fn load_runtime_closure(root_path: &str) -> Result<u64, String> {
    let table = unsafe { &mut *core::ptr::addr_of_mut!(OBJECTS) };
    let before = table.len();
    let root_idx = match table.iter().position(|o| o.path == root_path) {
        Some(i) => {
            if table[i].refs >= 0 {
                table[i].refs += 1;
            }
            i
        }
        None => {
            let mut o = match load_path(root_path) {
                Ok(v) => v,
                Err(e) => return Err(e),
            };
            o.refs = 1;
            o.nodelete = false;
            o.handle = next_handle();
            table.push(o);
            table.len() - 1
        }
    };
    let mut queue: Vec<usize> = Vec::new();
    queue.push(root_idx);
    let mut qi = 0usize;
    while qi < queue.len() {
        let i = queue[qi];
        qi += 1;
        let dir = parent_dir(&table[i].path);
        let needed = collect_needed(&table[i]);
        for name in needed {
            if let Some(j) = table.iter().position(|o| o.path.ends_with(&name)) {
                if j != i && table[j].refs >= 0 {
                    table[j].refs += 1;
                }
                continue;
            }
            let Some(full) = find_library(&name, &dir) else {
                let msg = alloc::format!(
                    "找不到依赖库 {}（已查找：{}/{}、/libraries/{}）",
                    name, dir, name, name
                );
                unload_added_from(before);
                return Err(msg);
            };
            println!("[rtld] dlopen: 装载依赖 {} -> {}", name, full);
            let mut d = match load_path(&full) {
                Ok(v) => v,
                Err(e) => {
                    unload_added_from(before);
                    return Err(e);
                }
            };
            d.refs = 1;
            d.nodelete = false;
            d.handle = next_handle();
            table.push(d);
            let j = table.len() - 1;
            queue.push(j);
        }
    }
    Ok(table[root_idx].handle)
}
/// `dlopen(path, flags)`：运行期装载一个共享库，返回**不透明句柄**（失败返回 NULL）。
///
/// **支持**：`RTLD_LAZY`/`RTLD_NOW`/`RTLD_GLOBAL`/`RTLD_LOCAL` 的语义（本实现一律**立即**
/// 解析全部重定位，故 LAZY 与 NOW 无区别——如实声明）；`RTLD_NOLOAD` 与
/// `RTLD_NODELETE` 均已实现。
///
/// **未做（如实声明）**：本函数**不**自动装载该对象的 `DT_NEEDED`——依赖库必须由调用方
/// 自己先 `dlopen`（`load_closure` 只用于启动期闭包）。因此 `dlclose` 的「仍有依赖者
/// 则拒绝卸载」判定，依据的是调用方**实际装载过**的那些对象所声明的 `DT_NEEDED`。
///
/// **带 `PT_TLS` 的 `.so` 现在可以装载**（2026-12-23）：启动期在 TP 之下预留了
/// `TLS_SURPLUS`，运行期从余量里往下领一块——`tls_off` 变大、**TP 不变**，所以
/// 已有模块那些「写死在 GOT 里的偏移」一个都不受影响，主线程立刻可访问新变量。
///
/// **边界（如实）**：①余量是固定预算，用完就报错并回滚；②在 `dlopen` **之前**就已存在的
/// 派生线程看不到新模块的初始值（它们的块里那一区是 0）——不崩，但也不对；
/// ③initial-exec 的块偏移要求 `tls_off` 是模块对齐的倍数，本实现只按
/// `max(p_align, 16)` 累积，对齐要求 > 16 的模块未验证。
#[unsafe(no_mangle)]
pub extern "C" fn dlopen(path: *const u8, flags: i32) -> *mut u8 {
    if path.is_null() {
        set_err("dlopen: path 为 NULL");
        return core::ptr::null_mut();
    }
    // 整个装载（查表 → 读文件 → mmap → 入表 → 重定位 → TLS）都在锁内：
    // 中途让另一个线程看到「已入表但还没重定位」的对象，它就会解析到错的地址。
    // 锁可重入，所以内部的 `resolve` 再取一次是安全的。
    let _g = TableGuard::new();
    let p = unsafe { read_cstr(path as u64) };
    // 未知旗标**如实拒绝**（S09：静默忽略等于给出错误的成功）。已知集合见上方常量；
    // RTLD_LAZY 与 RTLD_NOW 在本实现里无区别（一律立即解析全部重定位——如实声明）。
    const KNOWN: i32 = RTLD_LAZY | RTLD_NOW | RTLD_NOLOAD | RTLD_GLOBAL | RTLD_NODELETE;
    if (flags & !KNOWN) != 0 {
        set_err(&alloc::format!("dlopen: 不支持的旗标 0x{:x}", flags & !KNOWN));
        return core::ptr::null_mut();
    }
    let noload = (flags & RTLD_NOLOAD) != 0;
    // **先查已装载表**（按路径精确匹配；不做 realpath / 符号链接解析——如实声明）：
    //   - RTLD_NOLOAD：命中即返回**同一句柄**；未命中**不装载**，返回 NULL；
    //   - 普通 dlopen：命中即**递增引用计数**并返回同一句柄。
    // 此前每次调用都 push 一份新对象 ⇒ 同一个 .so 会有两份映射、两个互不相等的句柄。
    {
        let objs = unsafe { &mut *core::ptr::addr_of_mut!(OBJECTS) };
        if let Some(o) = objs.iter_mut().find(|o| o.path == p) {
            // **`RTLD_NOLOAD` 只是探询，不改引用计数**：否则「查一下在不在」每查一次就多
            // 锁一次引用，`dlclose` 永远到不了 0（实测：自己的验收程序连查三次就把对象
            // 永久钉住了）。
            if !noload && o.refs >= 0 {
                o.refs += 1;
            }
            let h = o.handle;
            unsafe { LAST_ERR = None };
            return h as *mut u8;
        }
    }
    if noload {
        set_err(&alloc::format!("dlopen: {} 未装载（RTLD_NOLOAD 不装载）", p));
        return core::ptr::null_mut();
    }
    // **装 root 及其 `DT_NEEDED` 闭包**（2026-12-24）。
    //
    // 此前只装 root：插件自己依赖别的库时，会在**急切符号解析**阶段以「未定义符号」
    // 失败——错误指不到「你少 dlopen 了一个依赖」，开发者只能靠猜。现在依赖自动装载，
    // 并按「依赖边」记账（每一条 DT_NEEDED 给被依赖方 +1）。
    let before = unsafe { (&*core::ptr::addr_of!(OBJECTS)).len() };
    let handle = match load_runtime_closure(&p) {
        Ok(h) => h,
        Err(e) => {
            set_err(&alloc::format!("dlopen: {}", e));
            return core::ptr::null_mut();
        }
    };
    if (flags & RTLD_NODELETE) != 0 {
        let objs = unsafe { &mut *core::ptr::addr_of_mut!(OBJECTS) };
        if let Some(i) = objs.iter().position(|o| o.handle == handle) {
            objs[i].nodelete = true;
        }
    }
    // 新装进来的对象里，带 `PT_TLS` 的逐个装进启动期预留的余量。
    {
        let mut tls_err: Option<String> = None;
        {
            let objs = unsafe { &*core::ptr::addr_of!(OBJECTS) };
            for i in before..objs.len() {
                if !objs[i].has_tls {
                    continue;
                }
                if let Err(e) = install_runtime_tls(&objs[i]) {
                    tls_err = Some(alloc::format!("dlopen: {} 的 TLS 装不进余量: {}", objs[i].path, e));
                    break;
                }
            }
        }
        if let Some(m) = tls_err {
            unload_added_from(before);
            set_err(&m);
            return core::ptr::null_mut();
        }
    }
    // 新对象的符号解析在**加入全局表之后**做：这样它能看见全局作用域，也能被看见。
    // （对已装载对象重复解析是**幂等**的：RELATIVE/GLOB_DAT/JUMP_SLOT 都写入同一值。）
    let objs = unsafe { &*core::ptr::addr_of!(OBJECTS) };
    println!("[rtld-DIAG] objects loaded: {}", objs.len());
    if let Err(e) = relocate_all(objs) {
        // 失败即回滚：对象已入表且映射已建立。若只返回 NULL 而不清理，就会留下
        // 一个「表里有、句柄无人知」的对象——地址空间泄漏，且后续对同一路径的
        // dlopen 会**命中它并返回一个从未成功装载过的句柄**。
        unload_added_from(before);
        set_err(&alloc::format!("dlopen: {} 重定位失败: {}", p, e));
        return core::ptr::null_mut();
    }
    unsafe { LAST_ERR = None };
    handle as *mut u8
}

/// `dlsym(handle, name)`：在指定句柄对应的对象里查符号（找不到返回 NULL）。
#[unsafe(no_mangle)]
pub extern "C" fn dlsym(handle: *mut u8, name: *const u8) -> *mut u8 {
    let _g = TableGuard::new();
    let h = handle as u64;
    if h == 0 || name.is_null() {
        set_err("dlsym: 句柄或名字非法");
        return core::ptr::null_mut();
    }
    let n = unsafe { read_cstr(name as u64) };
    let objs = unsafe { &*core::ptr::addr_of!(OBJECTS) };
    let Some(o) = objs.iter().find(|o| o.handle == h) else {
        set_err("dlsym: 未知句柄（可能已被 dlclose 摘除）");
        return core::ptr::null_mut();
    };
    for si in 1..o.nsyms() {
        if let Some((sn, val, shndx)) = o.sym(si) {
            if shndx != 0 && sn == n {
                return (o.base + val) as *mut u8;
            }
        }
    }
    set_err(&alloc::format!("dlsym: 未找到 {}", n));
    core::ptr::null_mut()
}

/// 取路径的最后一段。`DT_NEEDED` 里存的是裸库名（`libadd.so`），与装载时的全路径
/// 只能按尾段精确比对——用 `ends_with` 会把 `add.so` 误判成 `libadd.so` 的依赖。
fn basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// 在世对象里，第一个把 `objs[idx]` 声明为 `DT_NEEDED` 的对象路径（没有则 `None`）。
///
/// 为什么这道门不可省：`dlclose` 现在会把该对象的整段映射归还。若还有别的在世
/// 对象依赖它，那些对象里**已经写好**的 GOT/PLT 槽就指向已归还的物理帧——帧一旦被
/// 复用，就是静默野写。这与「符号查找失败」不同：后者可诊断，前者不可。故此处
/// **如实拒绝**卸载并指明是谁依赖，而不是把不可诊断的破坏留给运行期。
fn dependent_on(objs: &[Object], idx: usize) -> Option<String> {
    let target = basename(&objs[idx].path).to_string();
    for (i, o) in objs.iter().enumerate() {
        if i == idx {
            continue;
        }
        let strtab = dyn_get(&o.dyn_, DT_STRTAB);
        for (t, v) in &o.dyn_ {
            if *t != DT_NEEDED {
                continue;
            }
            if let Some(st) = strtab {
                let dep = unsafe { read_cstr(st + *v) };
                if dep == target {
                    return Some(o.path.clone());
                }
            }
        }
    }
    None
}

/// dlclose(handle)：递减引用计数；**最后一个引用**释放时**归还地址空间**并摘除对象。
///
/// ## 真回收（本项修掉的正是这里的旧行为）
///
/// 旧实现在引用归零时只把对象移出符号解析作用域，**不 munmap**。后果是地址空间
/// 只增不减：反复 dlopen/dlclose 同一个 .so 会持续消耗虚存与物理帧。
/// 现在归零且未置 `RTLD_NODELETE` 时执行：
///   1. **依赖者检查**——若还有在世对象声明依赖它，**拒绝**卸载（返回 -1 并说明
///      是谁依赖）。这不是保守，而是唯一安全的选择，理由见 `dependent_on`。
///   2. `munmap(base, map_len)`——与装载时的 `mmap` 严格成对；长度取自
///      `Object.map_len`，不重算。
///   3. 移出对象表。
///
/// **任何一步失败都复原引用计数**：否则对象会停在「表里有、计数为 0」，既不会被
/// 再次回收，也不会被任何调用方持有——纯粹的泄漏。`munmap` 失败时对象**留在表内**
/// （先 munmap 成功再 remove，顺序不可颠倒，否则失败后对象已不可达却仍占着映射）。
///
/// ## 卸载之后
///
/// 映射已归还 ⇒ `RTLD_NOLOAD` 查不到它，且**已取出的函数指针再调用是野指针**
/// （POSIX 下这是调用方的责任；本实现不再提供「仍可调用」的宽松行为）。
///
/// 启动期装载的对象（主程序与其 DT_NEEDED 闭包）引用计数为 -1（永不卸载），
/// 对它们的 dlclose 是**合法的空操作**（返回 0）。
///
/// 返回值：0 = 成功；-1 = 句柄非法/未知/仍有依赖者/munmap 失败（同时置 dlerror）。
#[unsafe(no_mangle)]
pub extern "C" fn dlclose(handle: *mut u8) -> i32 {
    let _g = TableGuard::new();
    let h = handle as u64;
    if h == 0 {
        set_err("dlclose: 句柄非法");
        return -1;
    }
    match dlclose_one(h) {
        Ok(()) => {
            unsafe { LAST_ERR = None };
            0
        }
        Err(e) => {
            set_err(&e);
            -1
        }
    }
}

/// 递减一个对象的引用计数；归零且未置 `RTLD_NODELETE` 时卸载它，并**递归**递减它声明的
/// 依赖（每一条 `DT_NEEDED` 边各持一次引用）。
///
/// **顺序不可颠倒**：先摘自己、再处理依赖。这样依赖侧的「仍有依赖者」检查看到的是
/// 「我已经不在了」之后的世界；反过来会把每条依赖都误判成仍被依赖。
fn dlclose_one(h: u64) -> Result<(), String> {
    // 依赖句柄先记下来：摘除对象会让下标整体前移，而**句柄是稳定的**。
    let dep_handles: Vec<u64> = {
        let objs = unsafe { &mut *core::ptr::addr_of_mut!(OBJECTS) };
        let Some(idx) = objs.iter().position(|o| o.handle == h) else {
            return Err("dlclose: 未知句柄".to_string());
        };
        if objs[idx].refs < 0 {
            return Ok(()); // 启动期对象：合法空操作
        }
        objs[idx].refs -= 1;
        if objs[idx].refs > 0 || objs[idx].nodelete {
            return Ok(());
        }
        if let Some(dep) = dependent_on(objs, idx) {
            objs[idx].refs = 1;
            return Err(alloc::format!(
                "dlclose: {} 仍被 {} 依赖（须先卸载依赖者）",
                objs[idx].path, dep
            ));
        }
        let mut deps: Vec<u64> = Vec::new();
        for name in collect_needed(&objs[idx]) {
            if let Some(j) = objs.iter().position(|o| o.path.ends_with(&name)) {
                if j != idx && objs[j].refs > 0 {
                    deps.push(objs[j].handle);
                }
            }
        }
        let base = objs[idx].base;
        let len = objs[idx].map_len;
        let path = objs[idx].path.clone();
        if let Err(e) = boruix_std::libsys::munmap(base, len) {
            objs[idx].refs = 1;
            return Err(alloc::format!(
                "dlclose: munmap(0x{:x}, {}) 失败: {:?}（对象仍留在表内）",
                base, len, e
            ));
        }
        objs.remove(idx);
        // **留证**：判据不是「没崩」，而是「反复装载仍落到同一个基址」。
        println!("[rtld] dlclose: 已归还映射 0x{:x}+0x{:x}（{}）", base, len, path);
        deps
    };
    for dh in dep_handles {
        if let Err(e) = dlclose_one(dh) {
            // 依赖卸不掉不该让「父对象已卸载」这件事回滚（它已经没了），如实记录。
            println!("[rtld] dlclose: 依赖卸载未完成（{}）", e);
        }
    }
    Ok(())
}

/// `dlerror()`：取最近一次错误描述（无错误返回 NULL）。
///
/// 返回的指针指向 rtld 内部存储，**下次调用可能被覆盖**（POSIX 同约定）。
#[unsafe(no_mangle)]
pub extern "C" fn dlerror() -> *const u8 {
    let e = unsafe { &*core::ptr::addr_of!(LAST_ERR) };
    match e {
        Some(s) => {
            // **不能直接返回 s.as_ptr()**：String / Vec<u8> 不保证末尾有 NUL，
            // C 的 %s 会越过缓冲区末尾继续读（实测粘上无关路径片段）。
            // 显式补 NUL，把「最近的错误」变成**合法的 C 串**。
            let v = unsafe { &mut *core::ptr::addr_of_mut!(LAST_ERR_C) };
            v.clear();
            v.extend_from_slice(s.as_bytes());
            v.push(0);
            v.as_ptr()
        }
        None => core::ptr::null(),
    }
}

/// 每模块 TLS 布局：`(tls_off, tls_size, tls_filesz, tls_init)` 四元一组。
///
/// **只有 rtld 知道它**（每个 `.so` 领到哪块、初始镜像在哪），所以「怎么给派生线程建块」
/// 必须由 rtld 实现；libc 那边只留一个**注入口**（`__boruix_tls_ops`）。
const TLS_DESC_MAX: usize = 32;
static mut TLS_DESC: [u64; TLS_DESC_MAX * 4] = [0; TLS_DESC_MAX * 4];
static mut TLS_DESC_N: u64 = 0;
/// 已分配的各模块块总量（TP 之下实际用掉多少）。
static mut TLS_TOTAL: u64 = 0;
/// 预留总量 = 启动期各模块的块 + `TLS_SURPLUS`。线程建块按它算大小，
/// 这样**运行期才出现的模块**也有现成的地址空间（读 0，而不是 #PF）。
static mut TLS_MAX: u64 = 0;
/// 主线程的 TP。`dlopen` 一个带 TLS 的 `.so` 时往这一块里搬初始镜像——
/// TP 不变，所以主线程**立刻**就能访问新模块的 `__thread` 变量。
static mut TLS_TP: u64 = 0;
/// 给**运行期装载**（dlopen）预留的 TLS 余量。
///
/// 为什么必须预留：initial-exec 的偏移是 `TP - tls_off` 的**固定值**，已经写进各模块
/// 的 GOT 槽。运行期若改变已有模块的偏移，它们的 GOT 会**全部失效**。预留余量后，
/// 新模块只是「占更低的地址」，老模块的偏移一个都不用动。余量用完就如实报错。
const TLS_SURPLUS: u64 = 16 * 1024;

/// 运行期第一次遇到带 `PT_TLS` 的 `.so` 时，**惰性**建出 TLS 区。
///
/// 为什么惰性：启动期闭包里没有任何模块带 `PT_TLS` 时（很常见——纯 C 程序 + 共享 libc），
/// `setup_tls` 会直接返回，一个字节都不占。若为了「以后可能要 dlopen」而无条件建区，
/// 每个动态程序都要多付一页 + 让 `fs_base` 变非零（那会把 libc 的 errno 从「进程兜底槽」
/// 切到 TCB 路径，属于不必要的语义改变）。
///
/// 可靠性前提：惰性建区只发生在 `TLS_TP == 0`，即**没有任何模块已有 TLS 偏移**，
/// 因此不存在「改了偏移让旧 GOT 失效」的问题。
fn runtime_tls_area(need_off: u64) -> Option<u64> {
    unsafe {
        if TLS_TP != 0 {
            return Some(TLS_TP);
        }
        const SLACK: u64 = 64;
        let max = align_up_to(need_off + TLS_SURPLUS, 64);
        let area = align_up_to(max + SLACK, 4096);
        let base = boruix_std::libsys::mmap_prot(area, 3).ok()?;
        let tp = base + max;
        // TCB 自指针：与 `setup_tls` 同一约定（缺它 `%fs:0` 读到 0 ⇒ 负地址 #PF）。
        core::ptr::write_volatile(tp as *mut u64, tp);
        core::ptr::write_volatile((tp + 8) as *mut u64, 0);
        core::ptr::write_volatile((tp + 16) as *mut u64, tp);
        if boruix_std::libsys::set_fs_base(tp).is_err() {
            return None;
        }
        TLS_MAX = max;
        TLS_TP = tp;
        println!("[rtld] 运行期建立 TLS 区：TP=0x{:x}（预留 {}+{} 字节）", tp, need_off, TLS_SURPLUS);
        Some(tp)
    }
}
/// 把某个模块的 TLS 布局追加进描述表（派生线程建块时按它搬初始镜像）。
fn push_tls_desc(off: u64, size: u64, filesz: u64, init: u64) {
    unsafe {
        let n = TLS_DESC_N as usize;
        if n >= TLS_DESC_MAX {
            return;
        }
        TLS_DESC[n * 4] = off;
        TLS_DESC[n * 4 + 1] = size;
        TLS_DESC[n * 4 + 2] = filesz;
        TLS_DESC[n * 4 + 3] = init;
        TLS_DESC_N = (n + 1) as u64;
    }
}

/// 给**派生线程**新建一块模块级 TLS，并把 `fs_base` 指过去。返回 0 成功。
///
/// 语义：**按初始镜像重建**，不是拷父线程的现值——线程启动时看到 `__thread` 变量的
/// 初始值（与 pthread 一致），父线程改过的值不会漏给子线程。
///
/// 由 libc 的 `__boruix_tls_thread_init()` 经 `__boruix_tls_ops[0]` 调到这里
/// （rtld 在装载结束时把自己的函数地址写进那个槽）。
pub extern "C" fn tls_thread_build() -> i64 {
    let used = unsafe { TLS_TOTAL };
    if used == 0 {
        return 0; // 没有任何模块带 PT_TLS：无事可做
    }
    // **按 `TLS_MAX`（含余量）建块**，不是按当前用量：这样运行期 `dlopen` 进来的模块
    // 在**已存在的线程**上也有一块现成（零）地址，读到 0 而不是 #PF。
    // 代价：每个线程多占 TLS_SURPLUS。语义边界（已写进 KNOWN-LIMITS）：这些线程看不到
    // 新模块的**初始值**——它们只保证「不崩、读到 0」。
    const SLACK: u64 = 64;
    let max = unsafe { TLS_MAX };
    let area = align_up_to(max + SLACK, 4096);
    let base = match boruix_std::libsys::mmap_prot(area, 3) {
        Ok(a) => a,
        Err(_) => return -1,
    };
    let tp = base + max;
    unsafe {
        // TCB 头（与主线程 setup_tls 同一约定，缺它 %fs:0 读到 0 ⇒ 负地址 #PF）
        core::ptr::write_volatile(tp as *mut u64, tp);
        core::ptr::write_volatile((tp + 8) as *mut u64, 0);
        core::ptr::write_volatile((tp + 16) as *mut u64, tp);
        let n = TLS_DESC_N as usize;
        for k in 0..n {
            let off = TLS_DESC[k * 4];
            let size = TLS_DESC[k * 4 + 1];
            let filesz = TLS_DESC[k * 4 + 2];
            let init = TLS_DESC[k * 4 + 3];
            let dst = tp - off;
            if filesz > 0 {
                core::ptr::copy_nonoverlapping(init as *const u8, dst as *mut u8, filesz as usize);
            }
            if size > filesz {
                core::ptr::write_bytes((dst + filesz) as *mut u8, 0, (size - filesz) as usize);
            }
        }
    }
    match boruix_std::libsys::set_fs_base(tp) {
        Ok(()) => 0,
        Err(_) => -2,
    }
}

/// 在**已装载对象**里找某个名字的定义（**不查内置表**）。
///
/// 与 `resolve` 的区别就是这一条：注入时我要的是「那个对象里的那块数据」本身，
/// 而不是全局作用域里第一个同名符号（那可能就是内置表里的函数）。
fn find_defined(objs: &[Object], name: &str) -> Option<u64> {
    for o in objs.iter() {
        for si in 1..o.nsyms() {
            if let Some((n, val, shndx)) = o.sym(si) {
                if shndx != 0 && n == name {
                    return Some(o.base + val);
                }
            }
        }
    }
    None
}

/// rtld 自己提供给被装载程序的符号（`resolve` 的**内置表**）。
fn builtin_symbol(name: &str) -> Option<u64> {
    let table: [(&str, usize); 4] = [
        // 先转成函数**指针**再转整数：直接 cast 函数项会被 lint 拒绝（实测警告）。
        ("dlopen", dlopen as *const () as usize),
        ("dlsym", dlsym as *const () as usize),
        ("dlclose", dlclose as *const () as usize),
        ("dlerror", dlerror as *const () as usize),
    ];
    table.iter().find(|(n, _)| *n == name).map(|(_, a)| *a as u64)
}

#[boruix_std::main]
fn main() {
    // **必须用 args_posix()**：`args()` 是入口块原样（argv[0]=整条命令行、无命令行时为空），
    // 而内核 ABI 给的是 argc=1 + 整条命令行 ⇒ 直接取 args() 拿不到可分派的参数。
    let argv: Vec<&[u8]> = args_posix().collect();
    println!("[rtld] BORUIX 用户态动态链接器（阶段 5 / 3P5-1）");
    // **skip argv[0]**：`args_posix()` 的 `argv[0]` 是**本程序的路径**（POSIX 惯例），
    // 真正的目标程序在 `argv[1]`。此前用 `first()` 会把 rtld 自己当成目标去装载。
    let Some(raw_path) = argv.get(1) else {
        println!("[rtld] 用法: rtld <program> [symbol]");
        return;
    };
    let path = match core::str::from_utf8(raw_path) {
        Ok(s) => s,
        Err(_) => {
            println!("[rtld] 路径不是合法 UTF-8");
            return;
        }
    };
    // 装载结果放进**全局表**：`dlopen` 运行期追加的对象要与启动期装载的处于同一作用域。
    match load_closure(path) {
        Ok(mut o) => {
            // 启动期对象同样分配**稳定句柄**、引用计数记为 -1（永不卸载）：
            // 这样 RTLD_NOLOAD 对主程序与其依赖也能如实返回同一句柄，
            // 而不是与「未装载」无法区分。
            for ob in o.iter_mut() {
                ob.handle = next_handle();
                ob.refs = -1;
            }
            unsafe { OBJECTS = o }
        }
        Err(e) => {
            println!("[rtld] 装载失败: {}", e);
            return;
        }
    }
    let objs = unsafe { &*core::ptr::addr_of!(OBJECTS) };
    println!("[rtld] 共装载 {} 个对象", objs.len());
    for (i, o) in objs.iter().enumerate() {
        println!("[rtld]   [{}] {} base=0x{:x}", i, o.path, o.base);
    }
    if let Err(e) = setup_tls(&objs) {
        println!("[rtld] TLS 建立失败: {}", e);
        return;
    }
    match relocate_all(&objs) {
        Ok(n) => println!("[rtld] 已应用 {} 个重定位", n),
        Err(e) => {
            println!("[rtld] 重定位失败: {}", e);
            return;
        }
    }
    // **转移到程序入口执行**（这才是「装载并运行」的完整语义）。
    //
    // 此前这里只会调用导出的 `check()`——那是我们自己的验收程序专用的；
    // 通用程序没有这个符号，于是「装载成功却什么也不做」。改为跳 `e_entry`。
    let entry = objs[0].entry;
    if entry == 0 {
        println!("[rtld] 主对象没有入口点（e_entry=0），不执行");
        return;
    }
    println!("[rtld] 转移到入口 @ 0x{:x}", entry);
    // **必须给程序一段自己的栈**（2026-12-23 实测结论）：
    //
    // 若直接在 rtld 的栈上跳入口，两者共用同一段栈——程序一启动就把它压穿，
    // 表现是 `#PF err=0x4` 且 `cr2` 落在**栈地址**（实测 `fault_addr=0x7fff02013780`），
    // 而不是代码地址。共用栈还会让程序的崩溃污染 rtld 自己的调用栈。
    const PROG_STACK: u64 = 1 << 20; // 1 MiB
    let stk = match boruix_std::libsys::mmap_prot(PROG_STACK, 3) {
        Ok(a) => a,
        Err(e) => {
            println!("[rtld] 分配程序栈失败: {:?}", e);
            return;
        }
    };
    let sp = (stk + PROG_STACK - 64) & !15u64;
    // **必须写一份合法的入口块**（2026-12-23 实测）：程序入口按 System V 约定从 `[rsp]` 读
    // `argc`、`[rsp+8]` 读 `argv`。新栈若留着未初始化内容，`user_main` 会拿 `argc=0` 与
    // 野 `argv`，`__boruix_init_environ` 一遍历就 SIGSEGV（实测 `rip` 正落在该函数内）。
    // 布局：argc | argv[0]=NULL | envp[0]=NULL。
    unsafe {
        *(sp as *mut u64) = 0;
        *((sp + 8) as *mut u64) = 0;
        *((sp + 16) as *mut u64) = 0;
    }
    println!("[rtld] 程序栈 0x{:x}..0x{:x} (1 MiB)，切换到入口", stk, stk + PROG_STACK);
    unsafe {
        core::arch::asm!(
            "mov rsp, {sp}",
            "xor rbp, rbp",
            // **必须 jmp 而不是 call**（2026-12-23 实测）：`_start` 按 System V 约定从 `[rsp]`
            // 读 `argc`，而 `call` 会先压入返回地址 ⇒ `[rsp]` 变成返回地址（实测 0x101000036），
            // `argc` 成为天文数字，`envp = argv + argc + 1` 立刻变野指针。
            // `_start` 以 `exit` 收尾、从不返回，故 `jmp` 语义正确。
            "jmp {f}",
            sp = in(reg) sp,
            f = in(reg) entry,
            options(noreturn)
        );
    }
}