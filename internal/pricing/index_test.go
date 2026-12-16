package pricing

import "testing"

func TestEmbeddedIndexIsBuiltOnceAndLooksUpCanonically(t *testing.T) {
	first, err := EmbeddedIndex()
	if err != nil {
		t.Fatal(err)
	}
	second, err := EmbeddedIndex()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("embedded index was rebuilt")
	}
	want, ok := first.Catalog().Providers["openai"]["gpt-4o"]
	if !ok {
		t.Fatal("embedded catalog is missing gpt-4o")
	}
	got, ok := first.Lookup("OpenAI", "openai/gpt-4o-2026-11-09")
	if !ok || got != want {
		t.Fatalf("Lookup = %+v %t, want %+v", got, ok, want)
	}
	if first.Len() == 0 {
		t.Fatal("index contains no rates")
	}
}

func TestIndexNormalizesProviderAndModelKeys(t *testing.T) {
	index := NewIndex(Catalog{
		Version: Version,
		Providers: map[string]map[string]Rate{
			"google": {"gemini.example": {Input: 1, Output: 2}},
		},
	})
	rate, ok := index.Lookup("vertex", "google/gemini.example")
	if !ok || rate.Input != 1 || rate.Output != 2 {
		t.Fatalf("Lookup = %+v %t", rate, ok)
	}
}
