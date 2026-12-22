# frozen_string_literal: true

require 'json'

# Reports the certificates managed by win_acme::certificate as a
# structured fact keyed by win-acme friendly name. Per certificate:
# common_name, subject, sans, issuer, serial_number, thumbprint,
# not_before, not_after, days_to_expiry, has_private_key, store,
# status (ok|warning|critical|expired|missing) and renewal_due.
# Thresholds come from the renewal config deployed by
# win_acme::renewal (certificate_warning_days /
# certificate_critical_days), defaulting to 30/7 days.
#
# The data comes from the deployed win-acme-facts.ps1 helper,
# which reads public certificate properties only - private-key
# material and credential files are never read or reported. The
# fact is nil when win-acme monitoring is not deployed at the
# install location (default C:\Program Files\win-acme, override
# with the WIN_ACME_INSTALL_DIR environment variable).
Facter.add('win_acme_certificates') do
  setcode do
    install_dir = ENV['WIN_ACME_INSTALL_DIR'].to_s.strip
    install_dir = 'C:\\Program Files\\win-acme' if install_dir.empty?
    script = "#{install_dir}\\.puppet\\win-acme-facts.ps1"
    if File.exist?(script)
      command = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"#{script}\""
      output = begin
        result = Facter::Core::Execution.execute(command)
        result.is_a?(String) ? result : result&.output
      rescue StandardError
        Facter::Util::Resolution.exec(command)
      end
      begin
        parsed = JSON.parse(output.to_s.strip)
        parsed if parsed.is_a?(Hash)
      rescue JSON::ParserError
        nil
      end
    end
  end
end
