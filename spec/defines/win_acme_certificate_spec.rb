# frozen_string_literal: true

require 'spec_helper'

describe 'win_acme::certificate' do
  let(:title) { 'example.com' }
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

  context 'with a valid source' do
    let(:params) { { source: 'manual', hosts: ['example.com'] } }

    it { is_expected.to compile.and_raise_error(%r{win_acme::certificate is not implemented yet}) }
  end

  context 'with ensure absent' do
    let(:params) { { ensure: 'absent', source: 'iis' } }

    it { is_expected.to compile.and_raise_error(%r{win_acme::certificate is not implemented yet}) }
  end

  context 'with an invalid source' do
    let(:params) { { source: 'apache' } }

    it { is_expected.to compile.and_raise_error(%r{Win_acme::Source}) }
  end

  context 'without source' do
    let(:params) { {} }

    it { is_expected.to compile.and_raise_error(%r{expects a value for parameter 'source'}) }
  end
end
