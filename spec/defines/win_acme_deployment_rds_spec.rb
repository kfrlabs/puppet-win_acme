# frozen_string_literal: true

require 'spec_helper'
require 'json'

describe 'win_acme::deployment::rds' do
  let(:title) { 'farm' }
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
    'C:\\Program Files\\win-acme\\.puppet\\deployments\\rds\\farm.json'
  end

  def manifest
    JSON.parse(catalogue.resource('file', manifest_file)[:content])
  end

  context 'with roles and a connection broker' do
    let(:params) do
      {
        certificate_friendly_name: 'rds.example.com',
        roles: %w[RDGateway RDWebAccess],
        connection_broker: 'broker.example.com',
      }
    end

    it { is_expected.to compile.with_all_deps }

    it 'publishes the rds target in the manifest' do
      expect(manifest['kind']).to eq('rds')
      expect(manifest['target']).to eq(
        'roles' => %w[RDGateway RDWebAccess],
        'connection_broker' => 'broker.example.com',
      )
    end
  end

  context 'without roles' do
    let(:params) { { certificate_friendly_name: 'rds.example.com' } }

    it { is_expected.to compile.and_raise_error(%r{expects a value for parameter 'roles'}) }
  end

  context 'with an invalid role' do
    let(:params) do
      {
        certificate_friendly_name: 'rds.example.com',
        roles: ['RDSessionHost'],
      }
    end

    it { is_expected.to compile.and_raise_error(%r{Win_acme::RdsRole}) }
  end

  context 'with ensure absent' do
    let(:params) do
      {
        ensure: 'absent',
        certificate_friendly_name: 'rds.example.com',
        roles: ['RDGateway'],
      }
    end

    it { is_expected.to compile.with_all_deps }
    it { is_expected.to contain_file(manifest_file).with_ensure('absent') }
  end
end
