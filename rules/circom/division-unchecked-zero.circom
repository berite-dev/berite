pragma circom 2.1.6;

template Div() {
    signal input a;
    signal input b;
    signal output c;
    // ruleid: berite.circom.division-unchecked-zero
    c <-- a / b;
    c * b === a;
}

template SafeInverse() {
    signal input in;
    signal output out;
    // ok: berite.circom.division-unchecked-zero
    out <-- in != 0 ? 1 / in : 0;
    out * in === 1;
}

template Half() {
    signal input a;
    signal output c;
    // ok: berite.circom.division-unchecked-zero
    c <-- a / 2;
    c * 2 === a;
}

template Slope() {
    signal input x[2];
    signal input y[2];
    signal output m;
    // ruleid: berite.circom.division-unchecked-zero
    m <-- (y[1] - y[0]) / (x[1] - x[0]);
    m * (x[1] - x[0]) === y[1] - y[0];
}

function half(x) {
    // ok: berite.circom.division-unchecked-zero
    return x / 2;
}
