package txscript

import (
	"testing"

	"github.com/btcsuite/btcd/wire/v2"
)

func TestSetMockVerification(t *testing.T) {
	// 1. P2WPKH / legacy ECDSA check with a malformed-against-sighash DER sig.
	compressedG := []byte{
		0x02, 0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0,
		0x62, 0x95, 0xce, 0x87, 0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d,
		0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
	}
	badDerSig := []byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, byte(SigHashAll)}

	scriptSig, err := NewScriptBuilder().AddData(badDerSig).Script()
	if err != nil {
		t.Fatalf("build scriptSig: %v", err)
	}
	scriptPubKey, err := NewScriptBuilder().AddData(compressedG).AddOp(OP_CHECKSIG).Script()
	if err != nil {
		t.Fatalf("build scriptPubKey: %v", err)
	}

	tx := wire.NewMsgTx(2)
	tx.AddTxIn(&wire.TxIn{SignatureScript: scriptSig, Sequence: wire.MaxTxInSequenceNum})
	tx.AddTxOut(wire.NewTxOut(1000, []byte{OP_TRUE}))
	fetcher := NewCannedPrevOutputFetcher(scriptPubKey, 1000)

	vmReal, err := NewEngine(scriptPubKey, tx, 0, ScriptVerifyDERSignatures, nil, nil, 1000, fetcher)
	if err != nil {
		t.Fatalf("NewEngine real ecdsa: %v", err)
	}
	if err := vmReal.Execute(); err == nil {
		t.Fatal("expected real ECDSA verification to reject invalid signature")
	}

	vmMock, err := NewEngine(scriptPubKey, tx, 0, ScriptVerifyDERSignatures, nil, nil, 1000, fetcher)
	if err != nil {
		t.Fatalf("NewEngine mock ecdsa: %v", err)
	}
	vmMock.SetMockVerification(true)
	if err := vmMock.Execute(); err != nil {
		t.Fatalf("expected mocked ECDSA verification to accept, got: %v", err)
	}

	// 2. Taproot key-path spend with invalid 64-byte Schnorr signature.
	xonlyG := compressedG[1:]
	tapSpk := append([]byte{OP_1, 0x20}, xonlyG...)
	badSchnorr := make([]byte, 64)
	badSchnorr[0] = 0x01
	badSchnorr[32] = 0x01

	tapTx := wire.NewMsgTx(2)
	tapTx.AddTxIn(&wire.TxIn{
		Witness:  wire.TxWitness{badSchnorr},
		Sequence: wire.MaxTxInSequenceNum,
	})
	tapTx.AddTxOut(wire.NewTxOut(1000, []byte{OP_TRUE}))
	tapFetcher := NewCannedPrevOutputFetcher(tapSpk, 1000)
	tapHashes := NewTxSigHashes(tapTx, tapFetcher)
	tapFlags := ScriptBip16 | ScriptVerifyWitness | ScriptVerifyTaproot

	vmTapReal, err := NewEngine(tapSpk, tapTx, 0, tapFlags, nil, tapHashes, 1000, tapFetcher)
	if err != nil {
		t.Fatalf("NewEngine real taproot: %v", err)
	}
	if err := vmTapReal.Execute(); err == nil {
		t.Fatal("expected real Taproot verification to reject invalid Schnorr signature")
	}

	vmTapMock, err := NewEngine(tapSpk, tapTx, 0, tapFlags, nil, tapHashes, 1000, tapFetcher)
	if err != nil {
		t.Fatalf("NewEngine mock taproot: %v", err)
	}
	vmTapMock.SetMockVerification(true)
	if err := vmTapMock.Execute(); err != nil {
		t.Fatalf("expected mocked Taproot verification to accept, got: %v", err)
	}

	// 3. CLTV check with unsatisfied locktime (tx.LockTime=0 < 10).
	cltvSpk, err := NewScriptBuilder().AddInt64(10).AddOp(OP_CHECKLOCKTIMEVERIFY).Script()
	if err != nil {
		t.Fatalf("build cltv script: %v", err)
	}
	cltvTx := wire.NewMsgTx(2)
	cltvTx.LockTime = 0
	cltvTx.AddTxIn(&wire.TxIn{Sequence: 0})
	cltvFetcher := NewCannedPrevOutputFetcher(cltvSpk, 1000)

	vmCltvReal, err := NewEngine(cltvSpk, cltvTx, 0, ScriptVerifyCheckLockTimeVerify, nil, nil, 1000, cltvFetcher)
	if err != nil {
		t.Fatalf("NewEngine real cltv: %v", err)
	}
	if err := vmCltvReal.Execute(); err == nil {
		t.Fatal("expected real CLTV verification to reject unsatisfied locktime")
	}

	vmCltvMock, err := NewEngine(cltvSpk, cltvTx, 0, ScriptVerifyCheckLockTimeVerify, nil, nil, 1000, cltvFetcher)
	if err != nil {
		t.Fatalf("NewEngine mock cltv: %v", err)
	}
	vmCltvMock.SetMockVerification(true)
	if err := vmCltvMock.Execute(); err != nil {
		t.Fatalf("expected mocked CLTV verification to accept, got: %v", err)
	}

	// 4. CSV check with tx.Version=1 (< 2).
	csvSpk, err := NewScriptBuilder().AddInt64(10).AddOp(OP_CHECKSEQUENCEVERIFY).Script()
	if err != nil {
		t.Fatalf("build csv script: %v", err)
	}
	csvTx := wire.NewMsgTx(1)
	csvTx.AddTxIn(&wire.TxIn{Sequence: 10})
	csvFetcher := NewCannedPrevOutputFetcher(csvSpk, 1000)

	vmCsvReal, err := NewEngine(csvSpk, csvTx, 0, ScriptVerifyCheckSequenceVerify, nil, nil, 1000, csvFetcher)
	if err != nil {
		t.Fatalf("NewEngine real csv: %v", err)
	}
	if err := vmCsvReal.Execute(); err == nil {
		t.Fatal("expected real CSV verification to reject version-1 transaction")
	}

	vmCsvMock, err := NewEngine(csvSpk, csvTx, 0, ScriptVerifyCheckSequenceVerify, nil, nil, 1000, csvFetcher)
	if err != nil {
		t.Fatalf("NewEngine mock csv: %v", err)
	}
	vmCsvMock.SetMockVerification(true)
	if err := vmCsvMock.Execute(); err != nil {
		t.Fatalf("expected mocked CSV verification to accept, got: %v", err)
	}
}
