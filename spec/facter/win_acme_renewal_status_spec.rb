# frozen_string_literal: true

require 'spec_helper'
require 'json'
require_relative '../../lib/facter/win_acme_renewal_status'

describe 'win_acme_renewal_status' do
  let(:status_file) { 'C:\\Program Files\\win-acme\\.puppet\\renewal\\status.json' }

  before do
    Facter.clear
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('WIN_ACME_INSTALL_DIR').and_return(nil)
  end

  context 'when no renewal has run yet' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with(status_file).and_return(false)
    end

    it { expect(Facter.fact(:win_acme_renewal_status).value).to be_nil }
  end

  context 'when status.json exists' do
    let(:status) do
      {
        'result' => 'success',
        'wacs_exit_code' => 0,
        'attempts' => 1,
        'finished_at' => '2026-12-22T03:01:44Z',
        'hook_failures' => [],
        'certificates' => { 'example.com' => { 'status' => 'ok', 'renewed' => true } },
      }
    end

    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with(status_file).and_return(true)
      allow(File).to receive(:read).with(status_file).and_return(JSON.generate(status))
    end

    it 'reports the last run result and per-certificate flags' do
      value = Facter.fact(:win_acme_renewal_status).value
      expect(value['result']).to eq('success')
      expect(value['attempts']).to eq(1)
      expect(value['certificates']['example.com']['renewed']).to be(true)
    end
  end

  context 'when status.json is unreadable JSON' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with(status_file).and_return(true)
      allow(File).to receive(:read).with(status_file).and_return('not json{')
    end

    it { expect(Facter.fact(:win_acme_renewal_status).value).to be_nil }
  end
end
