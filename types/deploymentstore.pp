# Target Windows certificate store for a certificate deployment
# (win_acme::deployment::* $stores): the certificate (with private
# key) is copied there by the deployment engine. Only machine
# personal/web-hosting stores and the current-user personal store
# are valid deployment targets - trust stores (Root, TrustedPeople,
# CA) must never receive deployable leaf/host certificates.
type Win_acme::DeploymentStore = Enum['LocalMachine\\My', 'LocalMachine\\WebHosting', 'CurrentUser\\My']
