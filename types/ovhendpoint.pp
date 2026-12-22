# OVH API endpoint (region) used by the OVH DNS script provider.
# Maps to the region base URLs documented by OVH:
# ovh-eu (https://eu.api.ovh.com/1.0), ovh-ca
# (https://ca.api.ovh.com/1.0), ovh-us (https://api.ovh.us/1.0),
# and the equivalent EU subsidiaries below.
type Win_acme::OvhEndpoint = Enum[
  'ovh-eu', 'ovh-ca', 'ovh-us', 'ovh-au', 'ovh-sg', 'ovh-gb',
  'ovh-de', 'ovh-ie', 'ovh-pl', 'ovh-pt', 'ovh-es', 'ovh-cz',
  'ovh-fi', 'ovh-lt', 'ovh-ma', 'ovh-sn', 'ovh-tn',
]
