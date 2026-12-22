# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::DownloadUrl' do
  it { is_expected.to allow_value('https://github.com/win-acme/win-acme/releases/download/v2.4.1/win-acme.v2.4.1.2444.x64.pluggable.zip') }
  it { is_expected.to allow_value('puppet:///modules/win_acme/win-acme.zip') }
  it { is_expected.not_to allow_value('http://artifacts.example.com/win-acme.zip') }
  it { is_expected.not_to allow_value('ftp://artifacts.example.com/win-acme.zip') }
  it { is_expected.not_to allow_value('C:\\packages\\win-acme.zip') }
end
