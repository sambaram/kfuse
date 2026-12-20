package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQueueHashChainAndVerify(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, QueueFileName)
	q, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Append(Record{EventType: EventSESSIONStart, Agent: "cli"}); err != nil {
		t.Fatal(err)
	}
	if err := q.Append(Record{EventType: EventSECRETRedacted, Provider: "anthropic", Metadata: map[string]string{"secret_type": "anthropic"}}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuditChain(path); err != nil {
		t.Fatalf("VerifyAuditChain: %v", err)
	}
	records, err := ReadQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 || records[0].Seq != 1 || records[0].PrevHash != genesisHash {
		t.Fatalf("records = %+v", records)
	}
	if records[1].PrevHash != records[0].Hash {
		t.Fatal("second record is not chained to the first")
	}
}

func TestVerifyAuditChainDetectsTamper(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, QueueFileName)
	q, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Append(Record{EventType: EventTOOLBlocked, Metadata: map[string]string{"rule": "destructive_shell"}}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 0x01
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAuditChain(path); err == nil {
		t.Fatal("tampered queue verified")
	}
}

func TestRotateKeepsSequenceAfterEmptyQueue(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, QueueFileName)
	cursor := filepath.Join(dir, CursorFileName)
	q, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q.Append(Record{EventType: EventSESSIONStart}); err != nil {
		t.Fatal(err)
	}
	records, err := ReadQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteCursorHash(cursor, records[0].Seq, records[0].Hash); err != nil {
		t.Fatal(err)
	}
	if err := RotateAcknowledged(path, records[0].Seq); err != nil {
		t.Fatal(err)
	}
	q2, err := OpenQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := q2.Append(Record{EventType: EventSECRETRedacted}); err != nil {
		t.Fatal(err)
	}
	next, err := ReadQueue(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(next) != 1 || next[0].Seq != 2 || next[0].PrevHash != records[0].Hash {
		t.Fatalf("rotated queue restarted the chain: %+v", next)
	}
	if err := VerifyAuditChain(path); err != nil {
		t.Fatalf("VerifyAuditChain after rotate: %v", err)
	}
}

func TestSanitizeMetadataDropsSecretValues(t *testing.T) {
	got := sanitizeMetadata(map[string]string{"token": "sk-ant-api03-not-a-real-secret-value"})
	if got["token"] != "redacted" {
		t.Fatalf("metadata = %#v", got)
	}
}
