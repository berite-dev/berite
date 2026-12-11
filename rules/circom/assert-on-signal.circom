pragma circom 2.1.6;

template Range(n) {
    signal input in;
    signal input limits[2];
    signal output out;
    // ok: berite.circom.assert-on-signal
    assert(n <= 252);
    // ruleid: berite.circom.assert-on-signal
    assert(in < 100);
    // ruleid: berite.circom.assert-on-signal
    assert(limits[0] <= in);
    out <== in;
}

template Fixed(n) {
    signal input in;
    var k = n * 2;
    // ok: berite.circom.assert-on-signal
    assert(k > 0);
    in === k;
}
