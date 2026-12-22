# frozen_string_literal: true

# Reports the installed win-acme (wacs.exe) file version, or nil when
# win-acme is not installed at the default install location.
# The install location mirrors the win_acme class $install_dir
# default; nodes with a custom $install_dir will report nil here.
Facter.add('win_acme_version') do
  setcode do
    wacs_exe = 'C:\\Program Files\\win-acme\\wacs.exe'
    if File.exist?(wacs_exe)
      command = "powershell.exe -NoProfile -NonInteractive -Command \"(Get-Item -LiteralPath '#{wacs_exe}').VersionInfo.FileVersion\""
      version = Facter::Util::Resolution.exec(command)
      version&.strip
    end
  end
end
