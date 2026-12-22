# frozen_string_literal: true

# Reports the installed win-acme (wacs.exe) file version, or nil when
# win-acme is not installed at the install location. The install
# location mirrors the win_acme class $install_dir default and can
# be overridden with the WIN_ACME_INSTALL_DIR environment variable
# - otherwise nodes with a custom $install_dir will report nil here.
Facter.add('win_acme_version') do
  setcode do
    install_dir = ENV['WIN_ACME_INSTALL_DIR'].to_s.strip
    install_dir = 'C:\\Program Files\\win-acme' if install_dir.empty?
    wacs_exe = "#{install_dir}\\wacs.exe"
    if File.exist?(wacs_exe)
      # Escape single quotes for the PowerShell single-quoted string
      # (a quote in WIN_ACME_INSTALL_DIR must not break out of it).
      escaped_exe = wacs_exe.gsub("'", "''")
      command = "powershell.exe -NoProfile -NonInteractive -Command \"(Get-Item -LiteralPath '#{escaped_exe}').VersionInfo.FileVersion\""
      version = begin
        result = Facter::Core::Execution.execute(command)
        result.is_a?(String) ? result : result&.output
      rescue StandardError
        Facter::Util::Resolution.exec(command)
      end
      version&.strip
    end
  end
end
