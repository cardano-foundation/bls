pragma circom 2.0.0;

// Step 12 auditor full reveal — Nova IVC step circuit with admin-mandated auditor.
//
// Extends Step 10's dynamic-auditor Nova step by enforcing that the chosen
// pk_audit is exactly the admin-mandated auditor key:
//   pk_audit == mandated_pk_audit
//
// It still proves:
//   1. Multi-message Twisted ElGamal encryption to pk_audit with shared r.
//   2. pk_audit is a member of the active-set Merkle tree rooted at auditor_root.
//   3. state_out commits all per-step public data.
//
// NovaSlim requires n_pub_in == n_pub_out == 1, so mandated_pk_audit and
// auditor_root are private instance data committed into state_out.

include "bitify.circom";
include "../PoseidonPreimage/poseidon_bls12_381.circom";
include "../TwistedElGamal/elgamal_encrypt.circom";
include "merkle.circom";

template AuditViewkeyAddrMandatedStep(auditorDepth) {
    // ---- public IVC state ----
    signal input state_in;
    signal output state_out;

    // ---- formerly public inputs, now private instance data ----
    signal input mandated_pk_audit[2];
    signal input auditor_root;

    // ---- private inputs ----
    signal input amount;
    signal input r;
    signal input pk_audit[2];
    signal input recipient_addr;
    signal input auditor_sibling[auditorDepth];
    signal input auditor_direction[auditorDepth];

    signal E[2];
    signal C[2];
    signal C_a0[2];
    signal C_a1[2];

    // Admin-mandated disclosure right.
    pk_audit[0] === mandated_pk_audit[0];
    pk_audit[1] === mandated_pk_audit[1];

    component rAmt = Num2Bits(32);
    rAmt.in <== amount;

    component rAddr = Num2Bits(32);
    rAddr.in <== recipient_addr;
    signal addr_limb0;
    signal addr_limb1;
    var l0 = 0;
    var l1 = 0;
    for (var i = 0; i < 16; i++) {
        l0 += rAddr.out[i] * (1 << i);
        l1 += rAddr.out[i + 16] * (1 << i);
    }
    addr_limb0 <== l0;
    addr_limb1 <== l1;

    component encAmt = TwistedElGamalEncrypt(253);
    encAmt.message <== amount;
    encAmt.randomness <== r;
    encAmt.pk[0] <== pk_audit[0];
    encAmt.pk[1] <== pk_audit[1];
    E[0] <== encAmt.E[0];
    E[1] <== encAmt.E[1];
    C[0] <== encAmt.C[0];
    C[1] <== encAmt.C[1];

    component encA0 = TwistedElGamalEncrypt(253);
    encA0.message <== addr_limb0;
    encA0.randomness <== r;
    encA0.pk[0] <== pk_audit[0];
    encA0.pk[1] <== pk_audit[1];
    encA0.E[0] === E[0];
    encA0.E[1] === E[1];
    C_a0[0] <== encA0.C[0];
    C_a0[1] <== encA0.C[1];

    component encA1 = TwistedElGamalEncrypt(253);
    encA1.message <== addr_limb1;
    encA1.randomness <== r;
    encA1.pk[0] <== pk_audit[0];
    encA1.pk[1] <== pk_audit[1];
    encA1.E[0] === E[0];
    encA1.E[1] === E[1];
    C_a1[0] <== encA1.C[0];
    C_a1[1] <== encA1.C[1];

    component auditorLeaf = PoseidonBLS12_381();
    auditorLeaf.in0 <== pk_audit[0];
    auditorLeaf.in1 <== pk_audit[1];

    component auditorPath = PoseidonMerklePath(auditorDepth);
    auditorPath.leaf <== auditorLeaf.out;
    auditorPath.root <== auditor_root;
    for (var i = 0; i < auditorDepth; i++) {
        auditorPath.sibling[i] <== auditor_sibling[i];
        auditorPath.direction[i] <== auditor_direction[i];
    }

    component c1 = PoseidonBLS12_381();
    c1.in0 <== E[0];
    c1.in1 <== E[1];
    component c2 = PoseidonBLS12_381();
    c2.in0 <== c1.out;
    c2.in1 <== C[0];
    component c3 = PoseidonBLS12_381();
    c3.in0 <== c2.out;
    c3.in1 <== C[1];
    component c4 = PoseidonBLS12_381();
    c4.in0 <== c3.out;
    c4.in1 <== C_a0[0];
    component c5 = PoseidonBLS12_381();
    c5.in0 <== c4.out;
    c5.in1 <== C_a0[1];
    component c6 = PoseidonBLS12_381();
    c6.in0 <== c5.out;
    c6.in1 <== C_a1[0];
    component c7 = PoseidonBLS12_381();
    c7.in0 <== c6.out;
    c7.in1 <== C_a1[1];
    component c8 = PoseidonBLS12_381();
    c8.in0 <== c7.out;
    c8.in1 <== mandated_pk_audit[0];
    component c9 = PoseidonBLS12_381();
    c9.in0 <== c8.out;
    c9.in1 <== mandated_pk_audit[1];
    component c10 = PoseidonBLS12_381();
    c10.in0 <== c9.out;
    c10.in1 <== auditor_root;

    state_in === 0;
    state_out <== c10.out;
}

component main {public [state_in]} = AuditViewkeyAddrMandatedStep(4);
