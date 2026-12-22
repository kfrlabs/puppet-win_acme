# frozen_string_literal: true

require 'spec_helper'
require_relative '../../lib/facter/win_acme_installed'

describe 'win_acme_installed' do
  before do
    Facter.clear
  end

  context 'when wacs.exe is not present' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with('C:\\Program Files\\win-acme\\wacs.exe').and_return(false)
    end

    it { expect(Facter.fact(:win_acme_installed).value).to be(false) }
  end

  context 'when wacs.exe is present' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with('C:\\Program Files\\win-acme\\wacs.exe').and_return(true)
    end

    it { expect(Facter.fact(:win_acme_installed).value).to be(true) }
  end
end
