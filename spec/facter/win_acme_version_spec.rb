# frozen_string_literal: true

require 'spec_helper'
require_relative '../../lib/facter/win_acme_version'

describe 'win_acme_version' do
  before do
    Facter.clear
  end

  context 'when wacs.exe is not present' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with('C:\\Program Files\\win-acme\\wacs.exe').and_return(false)
    end

    it { expect(Facter.fact(:win_acme_version).value).to be_nil }
  end

  context 'when wacs.exe is present' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with('C:\\Program Files\\win-acme\\wacs.exe').and_return(true)
      allow(Facter::Core::Execution).to receive(:execute).with(%r{Get-Item.*wacs\.exe}).and_return("2.4.1.2444\n")
    end

    it { expect(Facter.fact(:win_acme_version).value).to eq('2.4.1.2444') }
  end

  context 'with WIN_ACME_INSTALL_DIR set' do
    before do
      allow(ENV).to receive(:[]).and_call_original
      allow(ENV).to receive(:[]).with('WIN_ACME_INSTALL_DIR').and_return('D:\\Tools\\win-acme')
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with('D:\\Tools\\win-acme\\wacs.exe').and_return(true)
      allow(Facter::Core::Execution).to receive(:execute).with(%r{Get-Item.*D:\\Tools\\win-acme\\wacs\.exe}).and_return("2.4.1.2444\n")
    end

    it { expect(Facter.fact(:win_acme_version).value).to eq('2.4.1.2444') }
  end
end
