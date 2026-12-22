# frozen_string_literal: true

require 'json'

# Reports the outcome of the last unattended renewal run from
# the wrapper status file (.puppet\renewal\status.json, written
# by win-acme-renew.ps1 after every scheduled run): started/
# finished timestamps, duration, result, wacs exit code, attempt
# count, global hook results, hook failures and per-certificate
# status/thumbprint/renewal flags. The file contains no secret
# material (hook outputs are redacted before logging and are
# not included here at all).
#
# Nil when no renewal has run yet (or monitoring is not deployed
# at the install location; default C:\Program Files\win-acme,
# override with the WIN_ACME_INSTALL_DIR environment variable).
Facter.add('win_acme_renewal_status') do
  setcode do
    install_dir = ENV['WIN_ACME_INSTALL_DIR'].to_s.strip
    install_dir = 'C:\\Program Files\\win-acme' if install_dir.empty?
    status_file = "#{install_dir}\\.puppet\\renewal\\status.json"
    if File.exist?(status_file)
      begin
        parsed = JSON.parse(File.read(status_file))
        parsed if parsed.is_a?(Hash)
      rescue JSON::ParserError, Errno::ENOENT
        nil
      end
    end
  end
end
