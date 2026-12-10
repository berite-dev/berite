pragma circom 2.1.6;

template Check() {
    signal input a;
    signal input b;
    signal output out;
    // ruleid: berite.circom.field-overflow-bits
    component bits = Num2Bits(254);
    bits.in <== a;
    // ok: berite.circom.field-overflow-bits
    component bits253 = Num2Bits(253);
    bits253.in <== a;
    // ok: berite.circom.field-overflow-bits
    component strict = Num2Bits_strict();
    strict.in <== a;
    // ruleid: berite.circom.field-overflow-bits
    component lt = LessThan(254);
    lt.in[0] <== a;
    lt.in[1] <== b;
    // ok: berite.circom.field-overflow-bits
    component lt64 = LessThan(64);
    lt64.in[0] <== a;
    lt64.in[1] <== b;
    out <== lt.out * lt64.out;
}

template StrictBits() {
    signal input in;
    signal output out[254];
    // ok: berite.circom.field-overflow-bits
    component n2b = Num2Bits(254);
    component aliasCheck = AliasCheck();
    in ==> n2b.in;
    for (var i = 0; i < 254; i++) {
        n2b.out[i] ==> out[i];
        n2b.out[i] ==> aliasCheck.in[i];
    }
}
