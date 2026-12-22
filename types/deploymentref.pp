# Deployment reference used by win_acme::certificate's $deployments
# parameter: '<deployment-type>/<deployment-title>' such as
# 'iis/web' or 'exchange/main'. The type selects the
# win_acme::deployment::<type> defined type and the title selects
# one instance of it. The generic framework deployment is
# referenced as 'generic/<title>'. See docs/deployment.md and
# docs/adr/0014-certificate-deployment.md.
type Win_acme::DeploymentRef = Pattern['\A(generic|iis|exchange|rds|ldaps|script)/[A-Za-z0-9][A-Za-z0-9._-]*\z']
