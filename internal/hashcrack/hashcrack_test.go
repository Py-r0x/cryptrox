package hashcrack

import "testing"

func TestHashHexKnownVectors(t *testing.T) {
	cases := []struct {
		algorithm Algorithm
		input     string
		want      string
	}{
		{MD5, "password", "5f4dcc3b5aa765d61d8327deb882cf99"},
		{SHA1, "password", "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"},
		{SHA224, "password", "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"},
		{SHA256, "password", "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"},
		{SHA384, "password", "a8b64babd0aca91a59bdbb7761b421d4f2bb38280d3a75ba0f21f2bebc45583d446c598660c94ce680c47d19c30783a7"},
		{SHA512, "password", "b109f3bbbc244eb82441917ed06d618b9008dd09b3befd1b5e07394c706a8bb980b1d7785e5976ec049b46df5f1326af5a2ea6d103fd07c95385ffab0cacbc86"},
		{NTLM, "password", "8846f7eaee8fb117ad06bdd830b7586c"},
		{NTLM, "Password1", "64f12cddaa88057e06a81b54e73b949b"},
	}

	for _, c := range cases {
		got, err := HashHex(c.algorithm, []byte(c.input))
		if err != nil {
			t.Fatalf("HashHex(%s, %q) returned error: %v", c.algorithm, c.input, err)
		}
		if got != c.want {
			t.Errorf("HashHex(%s, %q) = %s, want %s", c.algorithm, c.input, got, c.want)
		}
	}
}

func TestParseAlgorithm(t *testing.T) {
	cases := []struct {
		input string
		want  Algorithm
		ok    bool
	}{
		{"md5", MD5, true},
		{"SHA256", SHA256, true},
		{"sha-512", SHA512, true},
		{"ntlm", NTLM, true},
		{"bcrypt", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := ParseAlgorithm(c.input)
		if ok != c.ok || got != c.want {
			t.Errorf("ParseAlgorithm(%q) = (%v, %v), want (%v, %v)", c.input, got, ok, c.want, c.ok)
		}
	}
}
