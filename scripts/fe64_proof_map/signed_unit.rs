// Compiled inside a private copy of IronProof's cert::blast module.
// Literals are least-significant first.
//
// `signed_unit` recognizes a true low bit followed by copies of one literal
// (`+1` or `-1` for every assignment). `signed_tail` generalizes this to any
// repeated top literal `u[k..w]` of length at least two: it sums the low `k`
// partial products and subtracts `s * (x << k)` via one `(w - k)`-bit adder
// with carry-in `s`. Both identities are proved for all bit widths in
// `SignedUnit.lean` (`Fe64.signed_unit`, `Fe64.signed_tail`).
fn signed_unit(blast: &mut Blaster<'_>, a: &[Lit], b: &[Lit]) -> Option<Vec<Lit>> {
    if a.len() < 2 || a.len() != b.len() {
        return None;
    }
    for (unit, value) in [(a, b), (b, a)] {
        let sign = unit[1];
        if unit[0] != blast.t || !unit[2..].iter().all(|&bit| bit == sign) {
            continue;
        }
        // The same two's complement as Op::Neg, followed by a word select.
        let inverted: Vec<_> = value.iter().map(|&bit| -bit).collect();
        let zeros = vec![blast.fls(); value.len()];
        let negative = blast.add_carry(&inverted, &zeros, blast.t).0;
        return Some(
            negative
                .into_iter()
                .zip(value)
                .map(|(neg, &pos)| blast.mux(sign, neg, pos))
                .collect(),
        );
    }
    None
}

fn signed_tail(blast: &mut Blaster<'_>, a: &[Lit], b: &[Lit]) -> Option<Vec<Lit>> {
    let w = a.len();
    if w < 3 || b.len() != w {
        return None;
    }
    let f = blast.fls();
    let tail_start = |v: &[Lit]| -> Option<usize> {
        let s = v[w - 1];
        if s == f {
            return None;
        }
        let mut k = w - 1;
        while k > 0 && v[k - 1] == s {
            k -= 1;
        }
        if w - k >= 2 { Some(k) } else { None }
    };
    let (u, x, k) = match (tail_start(a), tail_start(b)) {
        (Some(ka), Some(kb)) => {
            if ka <= kb {
                (a, b, ka)
            } else {
                (b, a, kb)
            }
        }
        (Some(ka), None) => (a, b, ka),
        (None, Some(kb)) => (b, a, kb),
        (None, None) => return None,
    };
    let s = u[k];
    let mut acc = vec![f; w];
    for (i, &ui) in u[..k].iter().enumerate() {
        if ui == f {
            continue;
        }
        let mut part = Vec::with_capacity(w - i);
        for &xj in &x[..w - i] {
            part.push(blast.and(ui, xj));
        }
        let (sum, _) = blast.add_carry(&acc[i..], &part, f);
        acc[i..].copy_from_slice(&sum);
    }
    // Subtract s * (x << k): add (s ? !x[j] : 0) at bits k..w with carry-in s.
    let rhs: Vec<_> = x[..w - k].iter().map(|&xj| blast.and(s, -xj)).collect();
    let (sum, _) = blast.add_carry(&acc[k..], &rhs, s);
    acc[k..].copy_from_slice(&sum);
    Some(acc)
}

#[cfg(test)]
mod signed_unit_tests {
    use super::*;
    use crate::cert::lrat::check_lrat;
    use crate::cert::testsolver::{Outcome, solve};

    fn mul_bits_ref(a: &[bool], b: &[bool]) -> Vec<bool> {
        let w = a.len();
        let mut acc = vec![false; w];
        for (i, &bi) in b.iter().enumerate() {
            if !bi {
                continue;
            }
            let mut carry = false;
            for j in 0..(w - i) {
                let s = (acc[i + j] as u8) + (a[j] as u8) + (carry as u8);
                acc[i + j] = (s & 1) != 0;
                carry = (s & 2) != 0;
            }
        }
        acc
    }

    #[test]
    fn require_the_whole_pattern() {
        let store = Store::new();
        let mut b = Blaster::new(&store);
        let t = b.t;
        let s = b.cnf.new_var();
        let x = b.cnf.new_var();
        for bad in [[-t, s, s, s], [x, s, s, s], [t, s, s, -s], [t, s, x, s]] {
            let plain = [x, -x, x, -x];
            assert!(signed_unit(&mut b, &bad, &plain).is_none());
            assert!(signed_unit(&mut b, &plain, &bad).is_none());
        }
        assert!(signed_unit(&mut b, &[], &[]).is_none());
        assert!(signed_unit(&mut b, &[t], &[x]).is_none());
        assert!(signed_unit(&mut b, &[t, s], &[x]).is_none());
    }

    #[test]
    fn signed_tail_requires_a_repeated_non_false_tail() {
        let store = Store::new();
        let mut b = Blaster::new(&store);
        let f = b.fls();
        let s = b.cnf.new_var();
        let x = b.cnf.new_var();
        let y = b.cnf.new_var();
        let plain = [x, y, -x, -y];
        for bad in [[x, y, f, f], [x, y, s, -s], [s, s, x, y]] {
            assert!(signed_tail(&mut b, &bad, &plain).is_none());
            assert!(signed_tail(&mut b, &plain, &bad).is_none());
        }
        assert!(signed_tail(&mut b, &[], &[]).is_none());
        assert!(signed_tail(&mut b, &[s, s], &[x, y]).is_none());
        assert!(signed_tail(&mut b, &[x, s, s], &[x, y]).is_none());
    }

    #[test]
    fn check_gates_in_both_orders() {
        let store = Store::new();
        for width in [2, 3, 4, 5, 6, 258] {
            let mut b = Blaster::new(&store);
            let sign = -b.cnf.new_var();
            let inputs: Vec<_> = (0..width).map(|_| b.cnf.new_var()).collect();
            let mut unit = vec![sign; width];
            unit[0] = b.t;
            for (a, c) in [(&inputs, &unit), (&unit, &inputs)] {
                let out = b.mul_bits(a, c);
                // The real caller width must use the linear-size circuit.
                assert!(b.cnf.clauses.len() < 64 * width);
                let count = if width == 258 { 6 } else { 1 << width };
                for n in 0..count {
                    let bits: Vec<_> = (0..width)
                        .map(|i| match (width, n) {
                            (258, 0) => false,
                            (258, 1) => true,
                            (258, 2) => i == 257,
                            (258, 3) => i == 0,
                            (258, 4) => i < 257,
                            (258, _) => i % 3 == 0,
                            _ => n & (1 << i) != 0,
                        })
                        .collect();
                    for negative in [false, true] {
                        let mut cnf = b.cnf.clone();
                        cnf.add_clause(&[if negative { sign } else { -sign }]);
                        for (&lit, &set) in inputs.iter().zip(&bits) {
                            cnf.add_clause(&[if set { lit } else { -lit }]);
                        }
                        // Negation preserves bits through the least significant
                        // one, then complements every remaining bit.
                        let wrong: Vec<_> = out
                            .iter()
                            .enumerate()
                            .map(|(i, &lit)| {
                                let expected = bits[i] ^ (negative && bits[..i].contains(&true));
                                if expected { -lit } else { lit }
                            })
                            .collect();
                        assert!(matches!(
                            solve(cnf.num_vars, &cnf.clauses, &[]),
                            Outcome::Sat(_)
                        ));
                        cnf.add_clause(&wrong);
                        let Outcome::Unsat(proof) = solve(cnf.num_vars, &cnf.clauses, &[]) else {
                            panic!(
                                "wrong product allowed for width {width}, n={n}, sign={negative}"
                            );
                        };
                        check_lrat(&cnf, &proof).expect("check disagreement refutation");
                    }
                }
            }
        }
    }

    #[test]
    fn signed_tail_checks_gates_in_both_orders() {
        let store = Store::new();
        // Exhaustively check widths 3..=5 at every split k <= w - 2.
        for width in [3usize, 4, 5] {
            for k in 0..=(width - 2) {
                let mut b = Blaster::new(&store);
                let sign = -b.cnf.new_var();
                let low_vars: Vec<_> = (0..k).map(|_| b.cnf.new_var()).collect();
                let x_vars: Vec<_> = (0..width).map(|_| b.cnf.new_var()).collect();
                let mut u_lits = low_vars.clone();
                u_lits.resize(width, sign);
                for (a, c) in [(&u_lits, &x_vars), (&x_vars, &u_lits)] {
                    let out = signed_tail(&mut b, a, c).expect("tail matches");
                    for u_lo in 0..(1usize << k) {
                        for neg in [false, true] {
                            let u_bits: Vec<bool> = (0..width)
                                .map(|i| if i < k { (u_lo & (1 << i)) != 0 } else { neg })
                                .collect();
                            for x_val in 0..(1usize << width) {
                                let x_bits: Vec<bool> =
                                    (0..width).map(|i| (x_val & (1 << i)) != 0).collect();
                                let expected = mul_bits_ref(&u_bits, &x_bits);
                                let mut cnf = b.cnf.clone();
                                cnf.add_clause(&[if neg { sign } else { -sign }]);
                                for (&lit, i) in low_vars.iter().zip(0..k) {
                                    let set = (u_lo & (1 << i)) != 0;
                                    cnf.add_clause(&[if set { lit } else { -lit }]);
                                }
                                for (&lit, &set) in x_vars.iter().zip(&x_bits) {
                                    cnf.add_clause(&[if set { lit } else { -lit }]);
                                }
                                assert!(matches!(
                                    solve(cnf.num_vars, &cnf.clauses, &[]),
                                    Outcome::Sat(_)
                                ));
                                let wrong: Vec<_> = out
                                    .iter()
                                    .zip(&expected)
                                    .map(|(&lit, &exp)| if exp { -lit } else { lit })
                                    .collect();
                                cnf.add_clause(&wrong);
                                let Outcome::Unsat(proof) =
                                    solve(cnf.num_vars, &cnf.clauses, &[])
                                else {
                                    panic!(
                                        "wrong tail product for w={width}, k={k}, u_lo={u_lo}, neg={neg}, x={x_val}"
                                    );
                                };
                                check_lrat(&cnf, &proof).expect("check tail refutation");
                            }
                        }
                    }
                }
            }
        }

        // Wide cases matching the round's 41-bit / 43-bit sign-extended multipliers
        // (including -2^20 and ±2^19) and a 258-bit operand.
        for (width, k) in [(41usize, 20), (43, 24), (258, 2)] {
            let mut b = Blaster::new(&store);
            let sign = b.cnf.new_var();
            let low_vars: Vec<_> = (0..k).map(|_| b.cnf.new_var()).collect();
            let x_vars: Vec<_> = (0..width).map(|_| b.cnf.new_var()).collect();
            let mut u_lits = low_vars.clone();
            u_lits.resize(width, sign);
            let out = signed_tail(&mut b, &u_lits, &x_vars).expect("wide tail matches");
            for (u_case, neg) in [(0usize, false), (0, true), (1, true), (2, false), (2, true)] {
                let u_bits: Vec<bool> = (0..width)
                    .map(|i| {
                        if i >= k {
                            neg
                        } else {
                            match u_case {
                                0 => false,
                                1 => i + 1 == k,
                                _ => i % 5 == 0,
                            }
                        }
                    })
                    .collect();
                for x_case in 0..4usize {
                    let x_bits: Vec<bool> = (0..width)
                        .map(|i| match x_case {
                            0 => false,
                            1 => i == 0,
                            2 => i == width - 1,
                            _ => i % 3 == 0,
                        })
                        .collect();
                    let expected = mul_bits_ref(&u_bits, &x_bits);
                    let mut cnf = b.cnf.clone();
                    cnf.add_clause(&[if neg { sign } else { -sign }]);
                    for (&lit, &set) in low_vars.iter().zip(&u_bits[..k]) {
                        cnf.add_clause(&[if set { lit } else { -lit }]);
                    }
                    for (&lit, &set) in x_vars.iter().zip(&x_bits) {
                        cnf.add_clause(&[if set { lit } else { -lit }]);
                    }
                    assert!(matches!(
                        solve(cnf.num_vars, &cnf.clauses, &[]),
                        Outcome::Sat(_)
                    ));
                    let wrong: Vec<_> = out
                        .iter()
                        .zip(&expected)
                        .map(|(&lit, &exp)| if exp { -lit } else { lit })
                        .collect();
                    cnf.add_clause(&wrong);
                    let Outcome::Unsat(proof) = solve(cnf.num_vars, &cnf.clauses, &[]) else {
                        panic!("wide tail mismatch at w={width}, k={k}");
                    };
                    check_lrat(&cnf, &proof).expect("check wide tail refutation");
                }
            }
        }
    }
}
