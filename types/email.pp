# Email address accepted for win-acme contact/notification settings.
# Deliberately a pragmatic shape check (local@domain.tld), not a full
# RFC 5322 validation.
type Win_acme::Email = Pattern['\A[^@\s]+@[^@\s]+\.[^@\s]+\z']
