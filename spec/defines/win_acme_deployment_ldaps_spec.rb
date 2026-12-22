# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::deployment::ldaps' do
  let(:title) { 'dc01' }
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
    'C:\\Program Files\\win-acme\\.puppet\\deployments\\ldaps\\dc01.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  context 'with a dns name' do
    let(:params) do
      {
        certificate_friendly_name: 'dc01.example.com',
        dns_name: 'dc01.example.com',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'publishes the ldaps target in the manifest' do
      expect(manifest['kind']).to eq('ldaps')
      expect(manifest['target']).to eq(
        'dns_name' => 'dc01.example.com',
        'restart_ad_ds' => false,
      )
    end
  end

  context 'with an invalid dns name' do
    let(:params) do
      {
        certificate_friendly_name: 'dc01.example.com',
        dns_name: 'dc 01.example.com',
      }
    end

    it { is_expected.to compile.and_raise_error(%r{is not a usable DNS name}) }
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        certificate_friendly_name: 'dc01.example.com',
        dns_name: 'dc01.example.com',
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
  end
end
