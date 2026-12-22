# TSIG HMAC algorithm accepted by the RFC2136 DNS validation
# plugin (--tsigkeyalgorithm). win-acme falls back to md5 when the
# value cannot be parsed, so the module validates it strictly and
# only passes it when set explicitly.
type Win_acme::TsigAlgorithm = Enum[
  'md5', 'sha1', 'sha224', 'sha256', 'sha256_128', 'sha384',
  'sha384_192', 'sha512', 'sha512_256',
]
