// Appended inside a temporary copy of the private inv module by check.py.
// Public arithmetic fixtures only. Never use this instrumented code on keys.
fn emit(st: &State) {
    print!("{}", st.zeta);
    for row in [st.f, st.g, st.d, st.e] {
        for limb in row {
            print!(" {limb}");
        }
    }
    println!();
}

pub fn trace() {
    for line in std::io::stdin().lines() {
        let line = line.expect("fixture");
        let mut words = line.split_whitespace();
        let input = std::array::from_fn(|_| {
            words
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .expect("fixture limb")
        });
        let [a, b, c, d] = invert(input);
        println!("{a} {b} {c} {d}");
    }
}
