pragma circom 2.1.6;

template Mul() {
    signal input a;
    signal input b;
    signal output c;
    signal d;
    // ruleid: berite.circom.assign-instead-of-constrain
    c <-- a * b;
    c === a * b;
    // ruleid: berite.circom.assign-instead-of-constrain
    d <-- a + b * 2;
    // ok: berite.circom.assign-instead-of-constrain
    d === a + b * 2;
}

template Witness(n) {
    signal input in;
    signal output bits[n];
    signal output inv;
    for (var i = 0; i < n; i++) {
        // ok: berite.circom.assign-instead-of-constrain
        bits[i] <-- (in >> i) & 1;
        bits[i] * (bits[i] - 1) === 0;
    }
    // ok: berite.circom.assign-instead-of-constrain
    inv <-- in != 0 ? 1 / in : 0;
    inv * in === 1;
}
