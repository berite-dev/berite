pragma circom 2.1.6;

template IsZero() {
    signal input in;
    signal output out;
    signal inv;
    // ok: berite.circom.unconstrained-assignment
    inv <-- in != 0 ? 1 / in : 0;
    out <== -in * inv + 1;
    in * out === 0;
}

template Inverse() {
    signal input in;
    signal output out;
    // ruleid: berite.circom.unconstrained-assignment
    out <-- 1 / in;
}

template Bits(n) {
    signal input in;
    signal output bits[n];
    var acc = 0;
    for (var i = 0; i < n; i++) {
        // ok: berite.circom.unconstrained-assignment
        bits[i] <-- (in >> i) & 1;
        bits[i] * (bits[i] - 1) === 0;
        acc += bits[i] * (1 << i);
    }
    acc === in;
}

template Copy(n) {
    signal input in[n];
    signal output out[n];
    for (var i = 0; i < n; i++) {
        // ruleid: berite.circom.unconstrained-assignment
        out[i] <-- in[i] * 2;
    }
}

template Square() {
    signal input a;
    signal output b;
    signal t;
    // ok: berite.circom.unconstrained-assignment
    t <-- a * a;
    b <== t + 1;
}

template Ratio() {
    signal input in[2];
    signal output out[2];
    // ok: berite.circom.unconstrained-assignment
    out[0] <-- in[0] / in[1];
    out[0] * in[1] === in[0];
    // ok: berite.circom.unconstrained-assignment
    out[1] <-- in[1] * 3;
    in[1] * 3 === out[1];
}
