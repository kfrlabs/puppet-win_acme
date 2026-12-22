# DNS host name accepted in certificate host lists, including a
# leading wildcard label (`*.example.com`) for wildcard
# certificates. Deliberately a pragmatic shape check (labels of
# letters/digits/hyphens, no leading/trailing hyphen per label);
# whether a name may be issued for a given ACME account is decided
# by the ACME server during validation.
type Win_acme::Hostname = Pattern['\A(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\z']
