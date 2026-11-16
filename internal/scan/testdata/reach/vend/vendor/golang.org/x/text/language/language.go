package language

type Tag struct{ s string }

func Parse(s string) (Tag, error) { return Tag{s}, nil }

func MustParse(s string) Tag { return Tag{s} }
