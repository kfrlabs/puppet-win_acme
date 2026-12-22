# frozen_string_literal: true

require 'spec_helper'
require 'json'
require_relative '../../lib/facter/win_acme_certificates'

describe 'win_acme_certificates' do
  let(:facts_script) { 'C:\\Program Files\\win-acme\\.puppet\\win-acme-facts.ps1' }

  before do
    Facter.clear
    allow(ENV).to receive(:[]).and_call_original
    allow(ENV).to receive(:[]).with('WIN_ACME_INSTALL_DIR').and_return(nil)
  end

  def sample_json
    JSON.generate(
      'example.com' => {
        'friendly_name' => 'example.com',
        'common_name' => 'example.com',
        'subject' => 'CN=example.com',
        'sans' => ['example.com', 'www.example.com'],
        'issuer' => "CN=R3, O=Let's Encrypt, C=US",
        'serial_number' => '04A1B2',
        'thumbprint' => '9F3AEXAMPLE',
        'not_before' => '2026-11-01T00:00:00Z',
        'not_after' => '2027-01-30T23:59:59Z',
        'days_to_expiry' => 47,
        'has_private_key' => true,
        'store' => 'LocalMachine\\WebHosting',
        'status' => 'ok',
        'renewal_due' => false,
      },
    )
  end

  context 'when the facts helper is not deployed' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with(facts_script).and_return(false)
    end

    it { expect(Facter.fact(:win_acme_certificates).value).to be_nil }
  end

  context 'when the facts helper returns certificate JSON' do
    before do
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with(facts_script).and_return(true)
      allow(Facter::Core::Execution).to receive(:execute).with(%r{win-acme-facts\.ps1}).and_return(sample_json)
    end

    it 'reports subject, SANs, issuer, expiry, thumbprint and status' do
      cert = Facter.fact(:win_acme_certificates).value['example.com']
      expect(cert['subject']).to eq('CN=example.com')
      expect(cert['sans']).to eq(['example.com', 'www.example.com'])
      expect(cert['issuer']).to include("Let's Encrypt")
      expect(cert['thumbprint']).to eq('9F3AEXAMPLE')
      expect(cert['not_after']).to eq('2027-01-30T23:59:59Z')
      expect(cert['days_to_expiry']).to eq(47)
      expect(cert['status']).to eq('ok')
    end

    it 'never carries private-key material fields' do
      cert = Facter.fact(:win_acme_certificates).value['example.com']
      expect(cert.keys.grep(%r{\Aprivate_(key|key_material)\z})).to be_empty
      expect(cert['has_private_key']).to be(true)
    end
  end

  context 'with WIN_ACME_INSTALL_DIR set' do
    before do
      allow(ENV).to receive(:[]).with('WIN_ACME_INSTALL_DIR').and_return('D:\\Tools\\win-acme')
      allow(File).to receive(:exist?).and_call_original
      allow(File).to receive(:exist?).with('D:\\Tools\\win-acme\\.puppet\\win-acme-facts.ps1').and_return(true)
      allow(Facter::Core::Execution).to receive(:execute).with(%r{D:\\Tools\\win-acme\\.puppet\\win-acme-facts\.ps1}).and_return('{}')
    end

    it { expect(Facter.fact(:win_acme_certificates).value).to eq({}) }
  end
end
