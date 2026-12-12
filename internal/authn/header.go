package authn

// BearerToken extracts the token from the values of the Authorization header.
// It returns ok=false, without saying why, unless there is exactly one header
// value of the form "Bearer <token>":
//
//   - the scheme is matched case-insensitively (RFC 9110) and followed by
//     exactly one space;
//   - the token is non-empty, at most MaxTokenLen bytes, and made only of
//     characters a token can contain, so control characters, spaces and
//     non-ASCII bytes are refused;
//   - several Authorization headers are refused, because which one a proxy or
//     the server would honour is ambiguous.
//
// BearerToken does not check that the token is genuine.
func BearerToken(values []string) (token string, ok bool) {
	if len(values) != 1 {
		return "", false
	}
	v := values[0]
	const scheme = "Bearer "
	if len(v) <= len(scheme) || len(v)-len(scheme) > MaxTokenLen {
		return "", false
	}
	for i := 0; i < len(scheme)-1; i++ {
		c := v[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != "bearer"[i] {
			return "", false
		}
	}
	if v[len(scheme)-1] != ' ' {
		return "", false
	}
	token = v[len(scheme):]
	for i := 0; i < len(token); i++ {
		c := token[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.':
		default:
			return "", false
		}
	}
	return token, true
}
