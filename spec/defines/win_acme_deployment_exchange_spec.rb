# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::deployment::exchange' do
  let(:title) { 'mail' }
  let(:facts) do
    {
      'os' => {
        'family' => 'Windows',
        'name' => 'Windows',
        'release' => { 'major' => '2022', 'full' => '10.0.20348' },
      },
    }
  end
  let(:pre_condition) { 'include win_acme' }

  def manifest_file
    'C:\\Program Files\\win-acme\\.puppet\\deployments\\exchange\\mail.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  context 'with services and a server name' do
    let(:params) do
      {
        certificate_friendly_name: 'mail.example.com',
        services: %w[IIS SMTP IMAP],
        server_name: 'EX01',
        restart_services: true,
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'publishes the exchange target in the manifest' do
      expect(manifest['kind']).to eq('exchange')
      expect(manifest['target']).to eq(
        'services' => %w[IIS SMTP IMAP],
        'server_name' => 'EX01',
        'restart_services' => true,
      )
    end
  end

  context 'with defaults' do
    let(:params) { { certificate_friendly_name: 'mail.example.com' } }

    it { is_expected.to compile.with_all_deps }

    it 'defaults to IIS and SMTP on the local server' do
      expect(manifest['target']).to eq(
        'services' => %w[IIS SMTP],
        'server_name' => nil,
        'restart_services' => false,
      )
    end
  end

  context 'with an invalid service' do
    let(:params) do
      {
        certificate_friendly_name: 'mail.example.com',
        services: ['Federation'],
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::ExchangeService}) }
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        certificate_friendly_name: 'mail.example.com',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
  end
end
