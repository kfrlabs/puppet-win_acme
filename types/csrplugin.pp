# CSR plugin used by a win-acme renewal to generate the key pair
# and certificate signing request. Mirrors the wacs --csr CLI
# argument. Key size (RSA) and curve (EC) are global win-acme
# settings managed by the win_acme class parameters
# $rsa_key_bits / $ec_curve, not per-renewal arguments.
type Win_acme::CsrPlugin = Enum['rsa', 'ec']
