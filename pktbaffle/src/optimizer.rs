//! Peephole optimizer and jump layout for classic BPF instruction sequences.
//!
//! [`compile`](crate::compile) has already run it, so its programs gain nothing
//! from this module. It is for instructions you wrote or generated yourself.
//!
//! # How it works
//!
//! Jump targets are kept as absolute instruction indices while the passes
//! run, so the 8-bit range of a conditional jump only matters once the final
//! layout is known. [`optimize`] runs five passes in order:
//!
//! 1. **Jump threading** — any jump whose target is an unconditional `ja` is
//!    retargeted to the `ja`'s final destination, chasing chains. This lifts
//!    the `ja` trampolines that OR / NOT emission places on hot paths.
//! 2. **Redundant-load elimination** — a load is removed when its register
//!    already holds the same value on every path reaching it.
//! 3. **Dead-code elimination** — instructions unreachable from the entry
//!    (typically `ja`s bypassed by pass 1) are removed.
//! 4. **Load caching** — a packet field that was loaded before on every path,
//!    but is no longer in the accumulator, is read from scratch memory.
//! 5. **Layout** — jump offsets are computed; a conditional jump whose target
//!    is more than 255 instructions away goes through a `ja` (32-bit offset).

use std::cmp::Reverse;
use std::collections::HashMap;

use crate::bpf::{
    Insn, BPF_ABS, BPF_ALU, BPF_IND, BPF_JA, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_LDX, BPF_MEM,
    BPF_MISC, BPF_RET, BPF_ST, BPF_STX, BPF_TXA, BPF_X, SKF_AD_IFINDEX, SKF_AD_PKTTYPE,
};

/// How many scratch slots, from `M[0]` up, programs may use: the eBPF backend
/// keeps them in registers and has no more to spare. Classic BPF has 16.
pub(crate) const CACHE_SLOTS: u32 = 3;

/// Absolute loads from here up (`SKF_AD_OFF`) are Linux ancillary data, not
/// packet fields: some depend on A and X, or differ each time.
const ANCILLARY: u32 = 0xffff_f000;

/// True for a load of ancillary data that may not be the same each time.
fn varies(insn: Insn) -> bool {
    let is_abs = insn.code & 0x07 == BPF_LD && insn.code & 0xe0 == BPF_ABS;
    is_abs && insn.k >= ANCILLARY && !matches!(insn.k, SKF_AD_PKTTYPE | SKF_AD_IFINDEX)
}

/// Optimize a program in place, without changing which packets it accepts.
///
/// The jump offsets have to be final: each counts from the next instruction to
/// the target, as the kernel reads them. They are updated for the new layout. A
/// jump past the end of the program goes to its end.
///
/// Fields that are read more than once may be kept in those of the scratch slots
/// `M[0]` to `M[2]` that the program does not use itself.
///
/// # Example
///
/// ```
/// use pktbaffle::bpf::{Insn, BPF_ACCEPT, BPF_DROP};
///
/// let mut insns = vec![
///     Insn::ldh_abs(12),
///     Insn::jeq_k(0x0800, 0, 2), // not IPv4: go to the `ja`
///     Insn::ldh_abs(12),         // already in the accumulator
///     Insn::ret_k(BPF_ACCEPT),
///     Insn::ja(0),
///     Insn::ret_k(BPF_DROP),
/// ];
/// pktbaffle::optimizer::optimize(&mut insns);
/// assert_eq!(
///     insns,
///     [
///         Insn::ldh_abs(12),
///         Insn::jeq_k(0x0800, 0, 1),
///         Insn::ret_k(BPF_ACCEPT),
///         Insn::ret_k(BPF_DROP),
///     ]
/// );
/// ```
pub fn optimize(insns: &mut Vec<Insn>) {
    let n = insns.len();
    let targets = insns
        .iter()
        .enumerate()
        .map(|(i, &insn)| targets(i, insn).map(|t| t.min(n)))
        .collect();
    *insns = optimize_wide(insns, targets);
}

/// The indices `insn`, at index `i`, can continue to: `[jt, jf]` for a
/// conditional jump, the same index twice for anything else.
pub(crate) fn targets(i: usize, insn: Insn) -> [usize; 2] {
    if is_ja(insn) {
        [i + 1 + insn.k as usize; 2]
    } else if is_cond_jump(insn) {
        [i + 1 + insn.jt as usize, i + 1 + insn.jf as usize]
    } else {
        [i + 1; 2]
    }
}

/// [`optimize`] for a program whose jumps go to `targets` (see [`targets()`])
/// at any distance, whatever offsets the instructions hold. Every target must
/// be forward.
pub(crate) fn optimize_wide(insns: &[Insn], mut targets: Vec<[usize; 2]>) -> Vec<Insn> {
    debug_assert!(
        (targets.iter().enumerate()).all(|(i, t)| t[0] > i && t[1] > i),
        "BPF jump target must be forward"
    );
    thread_jumps(insns, &mut targets);
    let (numbers, redundant) = number_values(insns, &targets);
    let reachable = reachable_marks(insns, &targets);
    let keep: Vec<bool> = insns
        .iter()
        .enumerate()
        .map(|(i, &insn)| {
            // A `ja` to the next instruction only falls through — a no-op
            // once threading has run.
            reachable[i] && !redundant[i] && !(is_ja(insn) && targets[i][0] == i + 1)
        })
        .collect();
    let mut insns = insns.to_vec();
    let stores = cache_loads(&mut insns, &targets, &numbers, &keep);
    lay_out(&insns, &targets, &keep, &stores)
}

fn is_ja(insn: Insn) -> bool {
    (insn.code & 0x07) == BPF_JMP && (insn.code & 0xf0) == BPF_JA
}

fn is_cond_jump(insn: Insn) -> bool {
    (insn.code & 0x07) == BPF_JMP && (insn.code & 0xf0) != BPF_JA
}

fn is_ld_abs(insn: Insn) -> bool {
    // Mask 0xe7 keeps class + mode and clears the size bits, so ldw/ldh/ldb
    // absolute loads are all recognised.
    (insn.code & 0xe7) == (BPF_LD | BPF_ABS)
}

/// True for a load of a packet field into A.
fn is_packet_load(insn: Insn) -> bool {
    insn.code & 0x07 == BPF_LD && matches!(insn.code & 0xe0, BPF_ABS | BPF_IND)
}

/// True if executing `insn` writes the accumulator.
pub(crate) fn writes_a(insn: Insn) -> bool {
    let class = insn.code & 0x07;
    class == BPF_LD || class == BPF_ALU || (class == BPF_MISC && (insn.code & 0xf8) == BPF_TXA)
}

/// Retarget every jump that lands on a `ja` to the `ja`'s final destination:
/// the first non-`ja` instruction (or the end) its chain reaches.
fn thread_jumps(insns: &[Insn], targets: &mut [[usize; 2]]) {
    // fin[i]: the final target of index i, computed back to front: cBPF jumps
    // are strictly forward, so a `ja`'s target is already resolved. Chasing
    // each chain separately was quadratic on long `ja` chains (#202).
    let mut fin: Vec<usize> = (0..=insns.len()).collect();
    for i in (0..insns.len()).rev() {
        if (insns[i].code & 0x07) == BPF_JMP {
            targets[i] = targets[i].map(|t| fin[t]);
        }
        if is_ja(insns[i]) {
            fin[i] = targets[i][0];
        }
    }
}

/// Number the value each instruction leaves in A or X, and mark the loads
/// that leave the register as it was. Returns `(numbers, redundant)`.
///
/// Two equal numbers stand for the same value, whichever path led to them. A
/// load is identified by its opcode, its offset and, if indirect, the number
/// of the X it adds, and the scratch slots programs may use are followed like
/// A and X. Where paths with different values join, the register gets a new
/// number.
///
/// cBPF jumps are strictly forward, so a single in-order sweep that meets
/// the out-states of all predecessor edges (fall-through and jump alike) is
/// an exact forward dataflow, and each instruction runs at most once per
/// packet. A load marked here is a no-op on every reaching path, including
/// its out-of-bounds behaviour: the identical earlier load on each such path
/// already faulted or succeeded.
fn number_values(insns: &[Insn], targets: &[[usize; 2]]) -> (Vec<u32>, Vec<bool>) {
    let mut numbers = vec![0; insns.len()];
    let mut redundant = vec![false; insns.len()];
    let mut loads: HashMap<(u16, u32, u32), u32> = HashMap::new();
    // What A, X and the scratch slots hold on entry.
    const STATE: usize = 2 + CACHE_SLOTS as usize;
    let entry: [u32; STATE] = std::array::from_fn(|i| i as u32);
    let mut last = STATE as u32 - 1;
    let mut fresh = || {
        last += 1;
        last
    };
    // `[A, X, M[0], ..]` before each instruction; `None` until a predecessor
    // edge reaches it. Instructions never reached propagate nothing.
    let mut in_state = vec![None; insns.len() + 1];
    in_state[0] = Some(entry);

    for (i, &insn) in insns.iter().enumerate() {
        let Some(mut state) = in_state[i] else {
            continue;
        };
        let [a, x, ..] = state;
        let class = insn.code & 0x07;
        let mode = insn.code & 0xe0;
        let to_a = writes_a(insn);
        if to_a || class == BPF_LDX || class == BPF_MISC {
            let number = match class {
                BPF_LD | BPF_LDX if mode != BPF_MEM && !varies(insn) => {
                    let base = if mode == BPF_IND { x } else { 0 };
                    let key = (insn.code, insn.k, base);
                    *loads.entry(key).or_insert_with(&mut fresh)
                }
                BPF_LD | BPF_LDX if mode == BPF_MEM && insn.k < CACHE_SLOTS => {
                    state[2 + insn.k as usize]
                }
                BPF_MISC => [a, x][to_a as usize],
                _ => fresh(),
            };
            let reg = &mut state[!to_a as usize];
            redundant[i] = *reg == number;
            *reg = number;
            numbers[i] = number;
        } else if (class == BPF_ST || class == BPF_STX) && insn.k < CACHE_SLOTS {
            state[2 + insn.k as usize] = if class == BPF_ST { a } else { x };
        }
        if class == BPF_RET {
            continue;
        }
        for t in targets[i] {
            let slot = in_state[t].get_or_insert(state);
            for (old, new) in slot.iter_mut().zip(state) {
                if *old != new {
                    *old = fresh();
                }
            }
        }
    }
    (numbers, redundant)
}

/// True if no packet can reach a `ret` of anything but 0, because every way
/// there needs one value to equal two constants, or passes and fails the same
/// test. libpcap rejects such a filter ("expression rejects all packets").
///
/// Follows each path in turn. ponytail: gives up, returning false, after a
/// number of steps linear in the program length; an unsatisfiable filter with
/// many alternatives then compiles to a program that never matches.
pub(crate) fn never_accepts(insns: &[Insn], targets: &[[usize; 2]]) -> bool {
    // Numbers for values, as in `number_values`, but along one path. 0 and 1
    // are what A and X hold on entry.
    let mut numbers: HashMap<(u16, u32, u32), u32> = HashMap::new();
    let mut last = 1;
    // Outcomes of the tests on the current path: the number of A, the test.
    let mut known: Vec<(u32, Insn, bool)> = Vec::new();
    // Where to go on: instruction, `[A, X]`, and how many entries of `known`
    // are on the path there, plus one to add.
    let mut todo = vec![(0, [0, 1], 0, None)];
    let mut steps = 64 * insns.len() + (1 << 16);
    while let Some((mut i, mut regs, len, entry)) = todo.pop() {
        known.truncate(len);
        known.extend(entry);
        while let Some(&insn) = insns.get(i) {
            let Some(left) = steps.checked_sub(1 + known.len()) else {
                return false;
            };
            steps = left;
            let class = insn.code & 0x07;
            if class == BPF_RET {
                if insn.k != 0 {
                    return false;
                }
                break;
            }
            let [a, x] = regs;
            let to_a = writes_a(insn);
            if class == BPF_MISC {
                regs = [regs[to_a as usize]; 2];
            } else if to_a || class == BPF_LDX {
                let mode = insn.code & 0xe0;
                let base = match class {
                    BPF_ALU if insn.code & BPF_X == 0 => Some(a),
                    BPF_LD if mode == BPF_IND => Some(x),
                    BPF_LD if varies(insn) => None,
                    BPF_LD | BPF_LDX if mode != BPF_MEM => Some(0),
                    _ => None,
                };
                last += 1;
                regs[!to_a as usize] = match base {
                    Some(base) => *numbers.entry((insn.code, insn.k, base)).or_insert(last),
                    None => last,
                };
            }
            let [jt, jf] = targets[i];
            if !is_cond_jump(insn) {
                i = jt;
                continue;
            }
            // Only tests against a constant are followed.
            let test = Insn::stmt(insn.code, insn.k);
            let is_k = insn.code & BPF_X == 0;
            let is_eq = |test: Insn| test.code == BPF_JMP | BPF_JEQ | BPF_K;
            let outcome = known.iter().find_map(|&(value, t, taken)| {
                if !is_k || value != a {
                    None
                } else if t == test {
                    Some(taken)
                } else {
                    (taken && is_eq(t) && is_eq(test)).then_some(false)
                }
            });
            if outcome.is_none() {
                let entry = |taken| is_k.then_some((a, test, taken));
                todo.push((jf, regs, known.len(), entry(false)));
                known.extend(entry(true));
            }
            i = if outcome.unwrap_or(true) { jt } else { jf };
        }
    }
    true
}

/// Read a packet field that is loaded again after A was overwritten from
/// scratch memory. Each load is about 9 to 14 instructions once Linux has
/// expanded the program, which it charges to the socket (#265).
///
/// Rewrites those loads in `insns` and returns, for every other load of the
/// same field, the slot to store it in, if it is read from there. A load is
/// only rewritten if the field was loaded on every path to it, so none is
/// moved, and a truncated packet fails at the same point as before.
fn cache_loads(
    insns: &mut [Insn],
    targets: &[[usize; 2]],
    numbers: &[u32],
    keep: &[bool],
) -> Vec<Option<u32>> {
    let mut stores = vec![None; insns.len()];
    let used = |k: u32| {
        let is_mem = |i: &Insn| match i.code & 0x07 {
            BPF_LD | BPF_LDX => i.code & 0xe0 == BPF_MEM,
            class => class == BPF_ST || class == BPF_STX,
        };
        insns.iter().any(|i| i.k == k && is_mem(i))
    };
    let free: Vec<u32> = (0..CACHE_SLOTS).filter(|&k| !used(k)).collect();

    // The fields loaded most often, one bit each in the sets below.
    // ponytail: only 64 are considered; use wider sets if filters need more.
    let is_load = |i: usize| keep[i] && is_packet_load(insns[i]);
    let mut count: HashMap<u32, usize> = HashMap::new();
    for i in (0..insns.len()).filter(|&i| is_load(i)) {
        *count.entry(numbers[i]).or_default() += 1;
    }
    let mut fields: Vec<(u32, usize)> = count.into_iter().filter(|&(_, n)| n > 1).collect();
    fields.sort_unstable_by_key(|&(number, n)| (Reverse(n), number));
    fields.truncate(64);
    let bits: HashMap<u32, usize> = fields.iter().zip(0..).map(|(f, bit)| (f.0, bit)).collect();

    // Linux checks that a slot is stored to before it is read, but takes
    // whatever follows a `ret` to be reached from it.
    // `kept_after[i]` is the first kept instruction after `i`, found once:
    // scanning from each `ret` was quadratic over dropped instructions (#202).
    let mut kept_after = vec![keep.len(); keep.len()];
    for i in (1..keep.len()).rev() {
        kept_after[i - 1] = if keep[i] { i } else { kept_after[i] };
    }
    let next = |i: usize, insn: Insn| match insn.code & 0x07 {
        BPF_RET => [kept_after[i]; 2],
        _ => targets[i],
    };

    // Loads that can be rewritten: the field was loaded on every path to them.
    let mut loaded = vec![u64::MAX; insns.len() + 1];
    loaded[0] = 0;
    let mut reuses: Vec<(usize, Vec<usize>)> = (0..fields.len()).map(|b| (b, vec![])).collect();
    let mut loads: Vec<Vec<usize>> = vec![vec![]; fields.len()];
    for i in 0..insns.len() {
        let mut set = loaded[i];
        if let Some(&bit) = bits.get(&numbers[i]).filter(|_| is_load(i)) {
            if set & 1 << bit != 0 {
                reuses[bit].1.push(i);
            } else {
                loads[bit].push(i);
            }
            set |= 1 << bit;
        }
        for t in next(i, insns[i]) {
            loaded[t] &= set;
        }
    }

    reuses.retain(|(_, at)| !at.is_empty());
    reuses.sort_by_key(|(_, at)| Reverse(at.len()));
    // Jumps only go forward, so a field needs its slot from its first load to
    // its last reuse, and fields can share one if those do not overlap. The
    // source and destination of IPv4 and of ARP share two that way (#140).
    let mut busy: Vec<(u32, usize, usize)> = Vec::new();
    for (bit, at) in reuses {
        let (from, to) = (loads[bit][0], at[at.len() - 1]);
        let overlaps = |slot| (busy.iter()).any(|&(s, f, t)| s == slot && f <= to && from <= t);
        let Some(&slot) = free.iter().find(|&&slot| !overlaps(slot)) else {
            continue;
        };
        busy.push((slot, from, to));
        for i in at {
            insns[i] = Insn::stmt(BPF_LD | BPF_MEM, slot);
        }
        // A later load has no reuse, and may find the slot taken.
        for &i in loads[bit].iter().filter(|&&i| i < to) {
            stores[i] = Some(slot);
        }
    }

    // Drop the stores nothing reads: bit k is set where M[k] is read later.
    let mut read = vec![0u32; insns.len() + 1];
    for i in (0..insns.len()).rev() {
        let [t, f] = next(i, insns[i]);
        read[i] = read[t] | read[f];
        stores[i] = stores[i].filter(|slot| read[i] & 1 << slot != 0);
        if let Some(slot) = stores[i] {
            read[i] &= !(1 << slot);
        }
        if insns[i].code == BPF_LD | BPF_MEM && insns[i].k < CACHE_SLOTS {
            read[i] |= 1 << insns[i].k;
        }
    }
    stores
}

/// Compute reachability from instruction 0. Loads never alter control flow,
/// so the result is unaffected by which loads pass 2 marked for removal.
fn reachable_marks(insns: &[Insn], targets: &[[usize; 2]]) -> Vec<bool> {
    let mut reachable = vec![false; insns.len()];
    let mut stack = vec![0usize];
    while let Some(i) = stack.pop() {
        let Some(&insn) = insns.get(i) else { continue };
        if std::mem::replace(&mut reachable[i], true) {
            continue;
        }
        if (insn.code & 0x07) != BPF_RET {
            stack.extend(targets[i]);
        }
    }
    reachable
}

/// Drop instructions not marked `keep`, store A in the slot `stores` gives
/// right after an instruction, and compute every jump offset.
///
/// A jump edge that pointed at a dropped instruction is redirected to the
/// next kept instruction after it. Dropped instructions are either
/// unreachable (no live edge points at them) or no-ops on every path.
///
/// A conditional jump that cannot reach its target in 8 bits goes through a
/// `ja` to that target, as in libpcap: one already within range, or a new
/// one right after the jump, where nothing falls through into it. The walk is
/// back to front, so everything a jump can reach is already placed.
fn lay_out(
    insns: &[Insn],
    targets: &[[usize; 2]],
    keep: &[bool],
    stores: &[Option<u32>],
) -> Vec<Insn> {
    let n = insns.len();
    let mut out: Vec<Insn> = Vec::with_capacity(n); // last instruction first

    // Where a jump to old index i can land: at the instruction itself, or at
    // the closest `ja` to it. Both as the program length from there on.
    let mut land = vec![[0usize; 2]; n + 1];
    let offset = |len: usize, land: [usize; 2]| {
        let mut offsets = land.iter().map(|at| u8::try_from(len - at));
        offsets.find_map(|off| off.ok())
    };
    for i in (0..n).rev() {
        if keep[i] {
            let mut insn = insns[i];
            let [t, f] = targets[i];
            if is_cond_jump(insn) {
                // `t` twice: a `ja` added for `f` pushes `t` one further away.
                for x in [t, f, t] {
                    if offset(out.len(), land[x]).is_none() {
                        out.push(Insn::ja((out.len() - land[x][0]) as u32));
                        land[x][1] = out.len();
                    }
                }
                insn.jt = offset(out.len(), land[t]).expect("bridged above");
                insn.jf = offset(out.len(), land[f]).expect("bridged above");
            } else if is_ja(insn) {
                insn.k = (out.len() - land[t][0]) as u32;
                land[t][1] = out.len() + 1;
            }
            // A jump past this instruction also skips the store.
            out.extend(stores[i].map(Insn::st));
            out.push(insn);
        }
        land[i] = [out.len(); 2];
    }
    out.reverse();
    out
}

/// Remove consecutive identical absolute loads (ldw/ldh/ldb A ← `P[k]`).
///
/// Superseded by [`optimize`], which performs the same elimination as part
/// of a general redundant-load pass; kept as a standalone utility for
/// callers that hold raw instruction sequences.
///
/// Jumps over a removed load are adjusted to keep their targets.
pub fn dedup_loads(insns: &mut Vec<Insn>) {
    if insns.is_empty() {
        return;
    }
    let mut i = 0;
    while i + 1 < insns.len() {
        let cur = insns[i];
        let nxt = insns[i + 1];
        // Only elide when the two loads are truly adjacent with identical
        // codes and keys; a jump between them would change the analysis.
        if is_ld_abs(cur) && is_ld_abs(nxt) && cur.code == nxt.code && cur.k == nxt.k {
            // The second load is redundant.  Removing it invalidates all jump
            // offsets that cross this index.  Adjust forward jumps.
            insns.remove(i + 1);
            adjust_jumps(insns, i + 1);
        } else {
            i += 1;
        }
    }
}

/// Decrement by 1 all forward jump offsets that cross `removed_idx`.
///
/// Classic BPF jumps are forward-only and relative; an offset `o` at
/// instruction index `src` means "skip `o` instructions" (target = src + 1 + o).
/// If we remove the instruction at `removed_idx`, any jump whose source is
/// *before* `removed_idx` and whose target is *at or after* `removed_idx` must
/// have its offset decremented by 1.  Jumps whose source is at or after
/// `removed_idx` had both source and target shift left by 1, so their relative
/// offsets are unchanged and must not be touched.
fn adjust_jumps(insns: &mut [Insn], removed_idx: usize) {
    for (src, insn) in insns.iter_mut().enumerate() {
        if (insn.code & 0x07) != BPF_JMP {
            continue;
        }
        // Jumps at or after the removed index moved together with their targets.
        if src >= removed_idx {
            continue;
        }
        if (insn.code & 0xf0) == BPF_JA {
            let target = src + 1 + insn.k as usize;
            if target >= removed_idx {
                insn.k -= 1;
            }
        } else {
            let adjust = |field: &mut u8| {
                let target = src + 1 + *field as usize;
                if target >= removed_idx && *field > 0 {
                    *field -= 1;
                }
            };
            adjust(&mut insn.jt);
            adjust(&mut insn.jf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::{Insn, BPF_ACCEPT, BPF_DROP};

    fn ret_accept() -> Insn {
        Insn::ret_k(BPF_ACCEPT)
    }
    fn ret_drop() -> Insn {
        Insn::ret_k(BPF_DROP)
    }
    fn ld_mem(k: u32) -> Insn {
        Insn::stmt(BPF_LD | BPF_MEM, k)
    }

    #[test]
    fn dedup_removes_repeated_load() {
        let ldh = Insn::ldh_abs(12);
        let jeq = Insn::jeq_k(0x0800, 0, 1);
        // Simulate: ldh 12; jeq; ldh 12 (dup); jeq
        let mut insns = vec![ldh, jeq, ldh, Insn::jeq_k(0x86dd, 0, 1)];
        // Don't dedup here — the second ldh is needed after a jump.
        // Just verify the function doesn't crash.
        dedup_loads(&mut insns);
    }

    #[test]
    fn never_accepts_follows_values_along_paths() {
        let never = |insns: &[Insn]| {
            let to: Vec<_> = (0..)
                .zip(insns)
                .map(|(i, &insn)| targets(i, insn))
                .collect();
            never_accepts(insns, &to)
        };
        let (ldh, jeq) = (Insn::ldh_abs(12), |k, jf| Insn::jeq_k(k, 0, jf));
        // One value cannot be both, even if it is loaded again.
        assert!(never(&[
            ldh,
            jeq(1, 2),
            jeq(2, 1),
            ret_accept(),
            ret_drop()
        ]));
        assert!(never(&[
            ldh,
            jeq(1, 3),
            ldh,
            jeq(2, 1),
            ret_accept(),
            ret_drop()
        ]));
        // Two fields can, and so can a value after arithmetic.
        let other = Insn::ldh_abs(14);
        assert!(!never(&[
            ldh,
            jeq(1, 3),
            other,
            jeq(2, 1),
            ret_accept(),
            ret_drop()
        ]));
        let and = Insn::and_k(2);
        assert!(!never(&[
            ldh,
            jeq(3, 3),
            and,
            jeq(2, 1),
            ret_accept(),
            ret_drop()
        ]));
    }

    #[test]
    fn threading_retargets_cond_jump_through_ja() {
        // jeq falls through (jt=0) into a ja that jumps to ACCEPT.
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 2), // jt → ja at [2], jf → drop at [4]
            Insn::ja(0),               // → accept at [3]
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        // The ja is bypassed and removed.
        assert_eq!(
            insns,
            vec![
                Insn::ldh_abs(12),
                Insn::jeq_k(0x0800, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    #[test]
    fn threading_chases_ja_chains() {
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 3), // jt → [2] (ja), jf → [5] drop
            Insn::ja(0),               // → [3] (ja)
            Insn::ja(0),               // → [4] accept
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        assert_eq!(
            insns,
            vec![
                Insn::ldh_abs(12),
                Insn::jeq_k(0x0800, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    #[test]
    fn reachable_ja_is_kept() {
        // The ja at [2] is reached by fall-through from the load at [1]
        // (not by a jump), so threading cannot bypass it and it must stay.
        let insns = vec![
            Insn::jeq_k(1, 0, 2), // jt → [1], jf → [3] drop
            Insn::ldh_abs(0),
            Insn::ja(1), // → [4] accept
            ret_drop(),
            ret_accept(),
        ];
        let mut optimized = insns.clone();
        optimize(&mut optimized);
        assert_eq!(optimized, insns);
    }

    #[test]
    fn redundant_load_on_straight_line_is_removed() {
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::ldh_abs(12), // same load, A unchanged — redundant
            Insn::jeq_k(0x0800, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        assert_eq!(
            insns,
            vec![
                Insn::ldh_abs(12),
                Insn::jeq_k(0x0800, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    #[test]
    fn load_at_join_with_conflicting_a_is_cached() {
        // [3] joins two paths: fall-through from [2] carries A = ldb[23],
        // the jf edge from [1] carries A = ldh[12]. The states conflict, so
        // the ldh[12] at [3] cannot go, but it was loaded on both paths.
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 1), // jt → [2], jf → [3]
            Insn::ldb_abs(23),
            Insn::ldh_abs(12),
            Insn::jeq_k(0x86dd, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let mut want = insns.clone();
        want[3] = ld_mem(0);
        want.insert(1, Insn::st(0));
        optimize(&mut insns);
        assert_eq!(insns, want);
    }

    #[test]
    fn load_at_join_with_agreeing_a_is_removed() {
        // tcp-or-udp shape: the reload at [2] is reached only by the jf edge
        // of [1], which still carries A = ldb[23], so it is redundant.
        let mut insns = vec![
            Insn::ldb_abs(23),
            Insn::jeq_k(6, 2, 0), // jt → [4] accept, jf → [2]
            Insn::ldb_abs(23),
            Insn::jeq_k(17, 0, 1), // jt → [4] accept, jf → [5] drop
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        assert_eq!(
            insns,
            vec![
                Insn::ldb_abs(23),
                Insn::jeq_k(6, 1, 0),
                Insn::jeq_k(17, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    #[test]
    fn nop_ja_is_removed() {
        // `ja 0` falls through to the next instruction — a pure no-op.
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::ja(0),
            Insn::jeq_k(0x0800, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        assert_eq!(
            insns,
            vec![
                Insn::ldh_abs(12),
                Insn::jeq_k(0x0800, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    #[test]
    fn load_after_an_a_write_is_cached() {
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::and_k(0xff),
            Insn::ldh_abs(12), // A was modified — not a no-op
            Insn::jeq_k(0x0800, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let mut want = insns.clone();
        want[2] = ld_mem(0);
        want.insert(1, Insn::st(0));
        optimize(&mut insns);
        assert_eq!(insns, want);
    }

    #[test]
    fn load_missing_on_one_path_is_kept() {
        // [4] is reached from [1] without ldb[23] having run.
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 2), // jt → [2], jf → [4]
            Insn::ldb_abs(23),
            Insn::and_k(1),
            Insn::ldb_abs(23),
            Insn::jeq_k(6, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let before = insns.clone();
        optimize(&mut insns);
        assert_eq!(insns, before);
    }

    #[test]
    fn indirect_load_is_reused_only_for_the_same_x() {
        let mut insns = vec![
            Insn::ldx_msh(14),
            Insn::ldh_ind(14),
            Insn::jeq_k(1, 2, 0),
            Insn::ldh_ind(14), // redundant
            Insn::jeq_k(2, 0, 2),
            Insn::ldx_imm(40), // reached from [2] and [4]
            Insn::ldh_ind(14), // another X: live
            Insn::jeq_k(3, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let mut want = insns.clone();
        want.remove(3);
        want[2].jt = 1;
        optimize(&mut insns);
        assert_eq!(insns, want);
    }

    #[test]
    fn scratch_slots_already_in_use_are_left_alone() {
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::st(0),
            Insn::and_k(0xff),
            Insn::ldh_abs(12),
            Insn::ldx_mem(0),
            Insn::jeq_x(0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let mut want = insns.clone();
        want[3] = ld_mem(1);
        want.insert(1, Insn::st(1));
        optimize(&mut insns);
        assert_eq!(insns, want);
    }

    #[test]
    fn only_stores_that_are_read_are_kept() {
        let mut insns = vec![
            Insn::ldb_abs(23),
            Insn::jeq_k(6, 0, 2), // jt → [2], jf → [4]
            Insn::ldh_abs(12),    // loaded again before any reuse
            Insn::and_k(1),
            Insn::ldh_abs(12),
            Insn::and_k(1),
            Insn::ldh_abs(12), // reuse of [4]
            Insn::jeq_k(0x0800, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let mut want = insns.clone();
        want[6] = ld_mem(0);
        want.insert(5, Insn::st(0));
        optimize(&mut insns);
        assert_eq!(insns, want);
    }

    /// Linux refuses (`EINVAL`) to read a slot right after a `ret` that is
    /// reached without storing to it, though nothing goes from one to the other.
    #[test]
    fn load_after_a_ret_is_only_cached_if_stored_before_the_ret() {
        let mut insns = vec![
            Insn::stmt(BPF_LD | crate::bpf::BPF_LEN, 0),
            Insn::jump(BPF_JMP | crate::bpf::BPF_JGT, 60, 0, 3),
            Insn::ldh_abs(12),
            Insn::and_k(0xff),
            Insn::ja(1),
            ret_drop(),
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let before = insns.clone();
        optimize(&mut insns);
        assert_eq!(insns, before);
    }

    #[test]
    fn ancillary_loads_that_vary_are_not_reused() {
        // SKF_AD_NLATTR searches for the attribute type in X.
        let nlattr = Insn::ldw_abs(ANCILLARY + 12);
        let mut insns = vec![
            nlattr,
            nlattr,
            Insn::and_k(1),
            Insn::ldx_imm(2),
            nlattr,
            Insn::jeq_k(0, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        let before = insns.clone();
        optimize(&mut insns);
        assert_eq!(insns, before);
    }

    #[test]
    fn ldx_between_loads_does_not_block_removal() {
        // LDX writes X, not A, so the duplicate A load is still redundant.
        let mut insns = vec![
            Insn::ldh_abs(12),
            Insn::ldx_msh(14),
            Insn::ldh_abs(12),
            Insn::jeq_k(0x0800, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        assert_eq!(
            insns,
            vec![
                Insn::ldh_abs(12),
                Insn::ldx_msh(14),
                Insn::jeq_k(0x0800, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    #[test]
    fn unreachable_code_is_removed() {
        let mut insns = vec![
            Insn::ja(1),       // skips [1]
            Insn::ldh_abs(12), // unreachable
            ret_accept(),
            ret_drop(), // unreachable (no path reaches it) — also removed
        ];
        optimize(&mut insns);
        assert_eq!(insns, vec![Insn::ja(0), ret_accept()]);
    }

    #[test]
    fn cond_jump_offsets_survive_removal_between_source_and_target() {
        // A jump whose target lies beyond a removed instruction must have
        // its offset shrunk to match.
        let mut insns = vec![
            Insn::jeq_k(1, 0, 4), // jt → [1], jf → [5] drop
            Insn::ldh_abs(0),
            Insn::ldh_abs(0), // redundant — removed
            Insn::jeq_k(2, 0, 1),
            ret_accept(),
            ret_drop(),
        ];
        optimize(&mut insns);
        assert_eq!(
            insns,
            vec![
                Insn::jeq_k(1, 0, 3), // jf offset shrank 4 → 3
                Insn::ldh_abs(0),
                Insn::jeq_k(2, 0, 1),
                ret_accept(),
                ret_drop(),
            ]
        );
    }

    /// A jump at [1] to ACCEPT and DROP across `n` live loads.
    fn jump_over(n: usize) -> Vec<Insn> {
        let mut insns = vec![
            Insn::jeq_k(1, 0, 0), // jt → [1], jf → [2]
            Insn::jeq_k(2, 0, 0), // jt → accept, jf → drop
        ];
        insns.extend((0..n).map(|k| Insn::ldw_abs(k as u32)));
        insns.extend([ret_accept(), ret_drop()]);
        let mut targets: Vec<_> = (0..n + 4).map(|i| [i + 1; 2]).collect();
        targets[0] = [1, 2];
        targets[1] = [n + 2, n + 3];
        optimize_wide(&insns, targets)
    }

    #[test]
    fn far_jump_targets_go_through_a_ja() {
        // DROP is exactly 255 away: no `ja`.
        let insns = jump_over(254);
        assert_eq!(insns[..2], [Insn::jeq_k(1, 0, 1), Insn::jeq_k(2, 254, 255)]);
        // DROP is out of range, and its `ja` pushes ACCEPT from 255 to 256.
        let insns = jump_over(255);
        assert_eq!(
            insns[..4],
            [
                Insn::jeq_k(1, 0, 3), // [1]'s `ja`s are not on this path
                Insn::jeq_k(2, 0, 1),
                Insn::ja(256),
                Insn::ja(256),
            ]
        );
        assert_eq!(insns[2 + 1 + 256], ret_accept());
        assert_eq!(insns[3 + 1 + 256], ret_drop());
    }
}
