# Azure environment accepted by the Azure DNS validation plugin
# (--azureenvironment): the well-known Azure clouds, or a custom
# Azure Resource Manager URI (for example an Azure Stack Hub
# endpoint). Mirrors the values win-acme itself offers.
type Win_acme::AzureEnvironment = Variant[
  Enum['AzureCloud', 'AzureChinaCloud', 'AzureGermanCloud', 'AzureUSGovernment'],
  Pattern['\Ahttps://\S+\z'],
]
