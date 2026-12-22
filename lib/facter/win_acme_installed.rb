# frozen_string_literal: true

# Reports whether win-acme is installed at the default install
# location (wacs.exe present). The install location mirrors the
# win_acme class $install_dir default; nodes with a custom
# $install_dir will report false here.
Facter.add('win_acme_installed') do
  setcode do
    File.exist?('C:\\Program Files\\win-acme\\wacs.exe')
  end
end
