# frozen_string_literal: true

require 'spec_helper'

describe 'Win_acme::Email' do
  it { is_expected.to allow_value('acme-admin@example.com') }
  it { is_expected.to allow_value('admin+alerts@mail.example.co.uk') }
  it { is_expected.not_to allow_value('not-an-email') }
  it { is_expected.not_to allow_value('admin@example') }
  it { is_expected.not_to allow_value('@example.com') }
  it { is_expected.not_to allow_value('') }
end
