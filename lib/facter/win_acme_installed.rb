# frozen_string_literal: true

# Reports whether win-acme is installed at the install location
# (wacs.exe present). The install location mirrors the win_acme
# class $install_dir default and can be overridden with the
# WIN_ACME_INSTALL_DIR environment variable - otherwise nodes
# with a custom $install_dir will report false here.
Facter.add('win_acme_installed') do
  setcode do
    install_dir = ENV['WIN_ACME_INSTALL_DIR'].to_s.strip
    install_dir = 'C:\\Program Files\\win-acme' if install_dir.empty?
    File.exist?("#{install_dir}\\wacs.exe")
  end
end
