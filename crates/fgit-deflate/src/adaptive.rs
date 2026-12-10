//! Frequency-derived Huffman coding for the opt-in adaptive profile.
//!
//! The match decisions are identical to FIXED_OR_STORED. Only their coding
//! changes: length-limited package-merge trees and RFC 1951 code-length runs
//! compete with the exact fixed and stored costs at the current bit offset.

use super::{
    CODE_LENGTH_ORDER, CancellationProbe, DISTANCE_BASE, DISTANCE_EXTRA, DeflateRefusal, Deflater,
    FIXED_SYMBOL_CODES, FixedToken, HUFFMAN_LENGTH_SLOTS, LENGTH_BASE, LENGTH_EXTRA,
    MAX_HUFFMAN_BITS, MatchIndex, Resource, deflate_resource_limit, distance_code,
    fixed_match_bits, length_code, reverse_low_bits,
};

const LITERAL_SYMBOLS: usize = 286;
const DISTANCE_SYMBOLS: usize = 30;
const LENGTH_SYMBOLS: usize = 19;
const MAX_CODE_LENGTH_BITS: u8 = 7;

#[derive(Clone, Copy, Debug)]
enum PackageKind {
    Symbol(usize),
    Pair(usize, usize),
}

#[derive(Clone, Copy, Debug)]
struct Package {
    weight: u64,
    kind: PackageKind,
}

/// Optimal binary lengths with a hard depth limit, using package-merge.
///
/// Each level merges the original sorted leaves with pairs from the preceding
/// level. Selecting the cheapest 2*n-2 items at the last level and unpacking
/// them counts each symbol's code length. Leaves precede packages of equal
/// weight; original symbol order resolves equal-frequency leaves. Those rules
/// are part of adaptive-huffman-v1's deterministic policy.
///
/// There are at most n + (max_bits-1)*(n-1) arena nodes, two lists of at most
/// 2*n-2 indices, and a depth-bounded traversal stack. No input frequency can
/// cause an unbounded tree or recursion.
fn limited_lengths<const N: usize>(
    frequencies: &[u64; N],
    max_bits: u8,
    complete_single: bool,
    charge: &mut impl FnMut(usize) -> Result<(), DeflateRefusal>,
) -> Result<[u8; N], DeflateRefusal> {
    if N == 0 || N > LITERAL_SYMBOLS || max_bits == 0 || max_bits > MAX_HUFFMAN_BITS {
        return Err(DeflateRefusal::InvalidProfile);
    }
    // Charge the bounded frequency scan and comparison sort before either.
    // The sort key is unique, so library sort tie behavior cannot affect bytes.
    charge(N * (usize::from(max_bits) + 1))?;
    let mut leaves = Vec::new();
    reserve(&mut leaves, N)?;
    for (symbol, &weight) in frequencies.iter().enumerate() {
        if weight != 0 {
            leaves.push(Package {
                weight,
                kind: PackageKind::Symbol(symbol),
            });
        }
    }
    let mut lengths = [0_u8; N];
    if leaves.len() <= 1 {
        let symbol = match leaves.first().map(|leaf| leaf.kind) {
            Some(PackageKind::Symbol(symbol)) => symbol,
            None => 0,
            Some(PackageKind::Pair(_, _)) => return Err(DeflateRefusal::InvalidProfile),
        };
        lengths[symbol] = 1;
        if complete_single {
            if N < 2 {
                return Err(DeflateRefusal::InvalidProfile);
            }
            lengths[usize::from(symbol == 0)] = 1;
        }
        return Ok(lengths);
    }
    if leaves.len() > (1_usize << max_bits) {
        return Err(DeflateRefusal::InvalidProfile);
    }
    leaves.sort_unstable_by_key(|leaf| {
        let symbol = match leaf.kind {
            PackageKind::Symbol(symbol) => symbol,
            PackageKind::Pair(_, _) => usize::MAX,
        };
        (leaf.weight, symbol)
    });
    let symbol_count = leaves.len();
    let selected_count = 2 * symbol_count - 2;
    let arena_bound = symbol_count + (usize::from(max_bits) - 1) * (symbol_count - 1);
    let mut arena = leaves;
    reserve(&mut arena, arena_bound - symbol_count)?;
    let mut current = Vec::new();
    let mut next = Vec::new();
    reserve(&mut current, selected_count)?;
    reserve(&mut next, selected_count)?;
    current.extend(0..symbol_count);
    for _ in 1..max_bits {
        let package_start = arena.len();
        for pair in current.as_chunks::<2>().0 {
            charge(1)?;
            let weight = arena[pair[0]]
                .weight
                .checked_add(arena[pair[1]].weight)
                .ok_or(DeflateRefusal::InvalidProfile)?;
            arena.push(Package {
                weight,
                kind: PackageKind::Pair(pair[0], pair[1]),
            });
        }
        let package_end = arena.len();
        next.clear();
        let (mut leaf, mut package) = (0, package_start);
        while next.len() < selected_count && (leaf < symbol_count || package < package_end) {
            charge(1)?;
            // Arena IDs make equal-weight leaves precede all packages and
            // preserve deterministic pair order amongst packages.
            let use_leaf = package == package_end
                || (leaf < symbol_count
                    && (arena[leaf].weight, leaf) <= (arena[package].weight, package));
            if use_leaf {
                next.push(leaf);
                leaf += 1;
            } else {
                next.push(package);
                package += 1;
            }
        }
        std::mem::swap(&mut current, &mut next);
    }
    if current.len() < selected_count {
        return Err(DeflateRefusal::InvalidProfile);
    }
    let mut pending = Vec::new();
    reserve(&mut pending, usize::from(max_bits) + 1)?;
    for &index in current.iter().take(selected_count) {
        pending.push(index);
        while let Some(index) = pending.pop() {
            charge(1)?;
            match arena[index].kind {
                PackageKind::Symbol(symbol) => {
                    lengths[symbol] += 1;
                    if lengths[symbol] > max_bits {
                        return Err(DeflateRefusal::InvalidProfile);
                    }
                }
                PackageKind::Pair(left, right) => {
                    pending.push(right);
                    pending.push(left);
                }
            }
        }
    }
    Ok(lengths)
}

fn reserve<T>(values: &mut Vec<T>, additional: usize) -> Result<(), DeflateRefusal> {
    let required = values.len().saturating_add(additional);
    values
        .try_reserve_exact(additional)
        .map_err(|_| deflate_resource_limit(Resource::Allocation, required, required))
}

/// Dense canonical codes avoid a linear symbol search for each emitted token.
#[derive(Debug)]
struct Codes<const N: usize> {
    codes: [(u16, u8); N],
}

impl<const N: usize> Codes<N> {
    fn build(lengths: &[u8; N]) -> Result<Self, DeflateRefusal> {
        let mut counts = [0_u16; HUFFMAN_LENGTH_SLOTS];
        for &length in lengths {
            if length > MAX_HUFFMAN_BITS {
                return Err(DeflateRefusal::InvalidProfile);
            }
            if length != 0 {
                counts[usize::from(length)] += 1;
            }
        }
        let mut available = 1_i32;
        for &count in counts.iter().skip(1) {
            available = 2 * available - i32::from(count);
            if available < 0 {
                return Err(DeflateRefusal::InvalidProfile);
            }
        }
        let mut next = [0_u16; HUFFMAN_LENGTH_SLOTS];
        let mut code = 0_u16;
        for bits in 1..=usize::from(MAX_HUFFMAN_BITS) {
            code = (code + counts[bits - 1]) << 1;
            next[bits] = code;
        }
        let mut codes = [(0_u16, 0_u8); N];
        for (symbol, &bits) in lengths.iter().enumerate() {
            if bits != 0 {
                codes[symbol] = (reverse_low_bits(next[usize::from(bits)], bits), bits);
                next[usize::from(bits)] += 1;
            }
        }
        Ok(Self { codes })
    }

    fn get(&self, symbol: usize) -> Result<(u16, u8), DeflateRefusal> {
        match self.codes.get(symbol).copied() {
            Some((code, bits)) if bits != 0 => Ok((code, bits)),
            _ => Err(DeflateRefusal::InvalidProfile),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct LengthRun {
    symbol: u8,
    extra: u16,
    extra_bits: u8,
}

/// RFC 1951's runs may cross the literal/distance table boundary.
fn length_runs(
    lengths: &[u8],
    charge: &mut impl FnMut(usize) -> Result<(), DeflateRefusal>,
) -> Result<Vec<LengthRun>, DeflateRefusal> {
    charge(lengths.len())?;
    let mut runs = Vec::new();
    reserve(&mut runs, lengths.len())?;
    let mut position = 0;
    while position < lengths.len() {
        let length = lengths[position];
        let mut end = position + 1;
        while end < lengths.len() && lengths[end] == length {
            end += 1;
        }
        let mut remaining = end - position;
        if length == 0 {
            while remaining >= 11 {
                let take = remaining.min(138);
                runs.push(LengthRun {
                    symbol: 18,
                    extra: u16::try_from(take - 11).map_err(|_| DeflateRefusal::InvalidProfile)?,
                    extra_bits: 7,
                });
                remaining -= take;
            }
            if remaining >= 3 {
                runs.push(LengthRun {
                    symbol: 17,
                    extra: u16::try_from(remaining - 3)
                        .map_err(|_| DeflateRefusal::InvalidProfile)?,
                    extra_bits: 3,
                });
                remaining = 0;
            }
        } else {
            runs.push(LengthRun {
                symbol: length,
                extra: 0,
                extra_bits: 0,
            });
            remaining -= 1;
            while remaining >= 3 {
                let take = remaining.min(6);
                runs.push(LengthRun {
                    symbol: 16,
                    extra: u16::try_from(take - 3).map_err(|_| DeflateRefusal::InvalidProfile)?,
                    extra_bits: 2,
                });
                remaining -= take;
            }
        }
        for _ in 0..remaining {
            runs.push(LengthRun {
                symbol: length,
                extra: 0,
                extra_bits: 0,
            });
        }
        position = end;
    }
    Ok(runs)
}

#[derive(Debug)]
struct DynamicPlan {
    literal_codes: Codes<LITERAL_SYMBOLS>,
    distance_codes: Codes<DISTANCE_SYMBOLS>,
    length_codes: Codes<LENGTH_SYMBOLS>,
    length_lengths: [u8; LENGTH_SYMBOLS],
    literal_count: usize,
    distance_count: usize,
    length_count: usize,
    runs: Vec<LengthRun>,
    bits: u64,
}

impl Deflater {
    pub(super) fn encode_adaptive_block(
        &mut self,
        block: &[u8],
        final_block: bool,
        control: &mut impl CancellationProbe,
    ) -> Result<(), DeflateRefusal> {
        // No tree header can beat a fixed EOB. This also avoids a match index
        // allocation for the empty final block after an exact block multiple.
        if block.is_empty() {
            self.write_bits(u16::from(final_block), 1)?;
            self.write_bits(1, 2)?;
            return self.write_fixed_symbol(256);
        }
        let mut tokens = std::mem::take(&mut self.fixed_tokens);
        tokens.clear();
        let reserved = tokens.try_reserve(block.len()).map_err(|_| {
            deflate_resource_limit(Resource::Allocation, self.profile.block_bytes, block.len())
        });
        let mut bytes = std::mem::take(&mut self.match_bytes);
        let result = reserved
            .and_then(|()| self.load_match_bytes(&mut bytes, block))
            .and_then(|history_len| {
                let mut fixed_bits = 3_u64 + u64::from(FIXED_SYMBOL_CODES[256].1);
                let mut matcher = MatchIndex::new(&bytes, history_len)?;
                let mut position = 0;
                while position < block.len() {
                    if let Some((length, distance)) =
                        self.find_match(&bytes, history_len, position, &matcher, control)?
                    {
                        fixed_bits += fixed_match_bits(length, distance)?;
                        tokens.push(FixedToken::Match {
                            length: u16::try_from(length)
                                .map_err(|_| DeflateRefusal::InvalidProfile)?,
                            distance: u16::try_from(distance)
                                .map_err(|_| DeflateRefusal::InvalidProfile)?,
                        });
                        matcher.record_emitted(position, length, &bytes)?;
                        position += length;
                    } else {
                        fixed_bits += u64::from(FIXED_SYMBOL_CODES[usize::from(block[position])].1);
                        tokens.push(FixedToken::Literal(block[position]));
                        matcher.record_emitted(position, 1, &bytes)?;
                        position += 1;
                    }
                }
                let padding = (8 - (u64::from(self.writer.used_bits) + 3) % 8) % 8;
                let stored_bits = 3 + padding + 32 + 8 * block.len() as u64;
                let use_stored = stored_bits < fixed_bits;
                let baseline_bits = if use_stored { stored_bits } else { fixed_bits };
                let plan = self.plan_dynamic(&tokens, control)?;
                // Final padding counts too. Ties retain the fixed/stored
                // choice; only a strict saving selects dynamic coding.
                if physical_cost(plan.bits, self.writer.used_bits, final_block)
                    < physical_cost(baseline_bits, self.writer.used_bits, final_block)
                {
                    return self.write_dynamic_plan(&plan, &tokens, final_block, control);
                }
                if use_stored {
                    return self.encode_stored_block(block, final_block);
                }
                self.write_bits(u16::from(final_block), 1)?;
                self.write_bits(1, 2)?;
                for &token in &tokens {
                    self.charge_work(control)?;
                    match token {
                        FixedToken::Literal(byte) => self.write_fixed_symbol(u16::from(byte))?,
                        FixedToken::Match { length, distance } => {
                            self.write_fixed_match(usize::from(length), usize::from(distance))?;
                        }
                    }
                }
                self.write_fixed_symbol(256)
            });
        self.match_bytes = bytes;
        self.fixed_tokens = tokens;
        result
    }

    fn plan_dynamic(
        &mut self,
        tokens: &[FixedToken],
        control: &mut impl CancellationProbe,
    ) -> Result<DynamicPlan, DeflateRefusal> {
        let mut literal_frequencies = [0_u64; LITERAL_SYMBOLS];
        let mut distance_frequencies = [0_u64; DISTANCE_SYMBOLS];
        literal_frequencies[256] = 1;
        let mut extra_bits = 0_u64;
        for &token in tokens {
            self.charge_work(control)?;
            match token {
                FixedToken::Literal(byte) => literal_frequencies[usize::from(byte)] += 1,
                FixedToken::Match { length, distance } => {
                    let length = length_code(usize::from(length))?;
                    let distance = distance_code(usize::from(distance))?;
                    literal_frequencies[257 + length] += 1;
                    distance_frequencies[distance] += 1;
                    extra_bits += u64::from(LENGTH_EXTRA[length] + DISTANCE_EXTRA[distance]);
                }
            }
        }
        let literal_count = literal_frequencies
            .iter()
            .rposition(|&frequency| frequency != 0)
            .map_or(257, |index| index + 1)
            .max(257);
        let distance_count = distance_frequencies
            .iter()
            .rposition(|&frequency| frequency != 0)
            .map_or(1, |index| index + 1);
        for count in [literal_count, distance_count, LENGTH_SYMBOLS] {
            if count > self.limits.max_huffman_symbols {
                return Err(deflate_resource_limit(
                    Resource::HuffmanSymbols,
                    self.limits.max_huffman_symbols,
                    count,
                ));
            }
        }
        let total_lengths = literal_count + distance_count;
        if total_lengths > self.limits.max_collection_elements {
            return Err(deflate_resource_limit(
                Resource::CollectionElements,
                self.limits.max_collection_elements,
                total_lengths,
            ));
        }
        let mut charge = |units| self.charge_units_exactly(control, units);
        let literal_lengths =
            limited_lengths(&literal_frequencies, MAX_HUFFMAN_BITS, false, &mut charge)?;
        let distance_lengths =
            limited_lengths(&distance_frequencies, MAX_HUFFMAN_BITS, false, &mut charge)?;
        let mut lengths = [0_u8; LITERAL_SYMBOLS + DISTANCE_SYMBOLS];
        lengths[..literal_count].copy_from_slice(&literal_lengths[..literal_count]);
        lengths[literal_count..total_lengths].copy_from_slice(&distance_lengths[..distance_count]);
        let runs = length_runs(&lengths[..total_lengths], &mut charge)?;
        let mut length_frequencies = [0_u64; LENGTH_SYMBOLS];
        for run in &runs {
            length_frequencies[usize::from(run.symbol)] += 1;
        }
        let length_lengths =
            limited_lengths(&length_frequencies, MAX_CODE_LENGTH_BITS, true, &mut charge)?;
        let length_count = CODE_LENGTH_ORDER
            .iter()
            .rposition(|&symbol| length_lengths[symbol] != 0)
            .map_or(4, |index| index + 1)
            .max(4);
        charge(LITERAL_SYMBOLS + DISTANCE_SYMBOLS + LENGTH_SYMBOLS + runs.len())?;
        let mut bits = 3 + 5 + 5 + 4 + 3 * length_count as u64 + extra_bits;
        for (&frequency, &length) in literal_frequencies.iter().zip(&literal_lengths) {
            bits += frequency * u64::from(length);
        }
        for (&frequency, &length) in distance_frequencies.iter().zip(&distance_lengths) {
            bits += frequency * u64::from(length);
        }
        for run in &runs {
            bits += u64::from(length_lengths[usize::from(run.symbol)] + run.extra_bits);
        }
        Ok(DynamicPlan {
            literal_codes: Codes::build(&literal_lengths)?,
            distance_codes: Codes::build(&distance_lengths)?,
            length_codes: Codes::build(&length_lengths)?,
            length_lengths,
            literal_count,
            distance_count,
            length_count,
            runs,
            bits,
        })
    }

    fn write_adaptive_code<const N: usize>(
        &mut self,
        codes: &Codes<N>,
        symbol: usize,
    ) -> Result<(), DeflateRefusal> {
        let (value, bits) = codes.get(symbol)?;
        self.write_bits(value, bits)
    }

    fn write_dynamic_plan(
        &mut self,
        plan: &DynamicPlan,
        tokens: &[FixedToken],
        final_block: bool,
        control: &mut impl CancellationProbe,
    ) -> Result<(), DeflateRefusal> {
        self.write_bits(u16::from(final_block), 1)?;
        self.write_bits(2, 2)?;
        self.write_bits(
            u16::try_from(plan.literal_count - 257).map_err(|_| DeflateRefusal::InvalidProfile)?,
            5,
        )?;
        self.write_bits(
            u16::try_from(plan.distance_count - 1).map_err(|_| DeflateRefusal::InvalidProfile)?,
            5,
        )?;
        self.write_bits(
            u16::try_from(plan.length_count - 4).map_err(|_| DeflateRefusal::InvalidProfile)?,
            4,
        )?;
        for &index in CODE_LENGTH_ORDER.iter().take(plan.length_count) {
            self.write_bits(u16::from(plan.length_lengths[index]), 3)?;
        }
        for run in &plan.runs {
            self.charge_work(control)?;
            self.write_adaptive_code(&plan.length_codes, usize::from(run.symbol))?;
            self.write_bits(run.extra, run.extra_bits)?;
        }
        for &token in tokens {
            self.charge_work(control)?;
            match token {
                FixedToken::Literal(byte) => {
                    self.write_adaptive_code(&plan.literal_codes, usize::from(byte))?;
                }
                FixedToken::Match { length, distance } => {
                    let length = usize::from(length);
                    let distance = usize::from(distance);
                    let length_index = length_code(length)?;
                    let distance_index = distance_code(distance)?;
                    self.write_adaptive_code(&plan.literal_codes, 257 + length_index)?;
                    self.write_bits(
                        u16::try_from(length - LENGTH_BASE[length_index])
                            .map_err(|_| DeflateRefusal::InvalidProfile)?,
                        LENGTH_EXTRA[length_index],
                    )?;
                    self.write_adaptive_code(&plan.distance_codes, distance_index)?;
                    self.write_bits(
                        u16::try_from(distance - DISTANCE_BASE[distance_index])
                            .map_err(|_| DeflateRefusal::InvalidProfile)?,
                        DISTANCE_EXTRA[distance_index],
                    )?;
                }
            }
        }
        self.write_adaptive_code(&plan.literal_codes, 256)
    }
}

fn physical_cost(bits: u64, used_bits: u8, final_block: bool) -> u64 {
    if final_block {
        (u64::from(used_bits) + bits).div_ceil(8) * 8 - u64::from(used_bits)
    } else {
        bits
    }
}

#[cfg(test)]
mod tests;
