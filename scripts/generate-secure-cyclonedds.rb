#!/usr/bin/env ruby
# frozen_string_literal: true

require "yaml"
require "cgi"
require "fileutils"

inventory = YAML.safe_load(File.read("deploy/inventory.yaml")).fetch("hosts")
output_dir = "config/cyclonedds"
FileUtils.mkdir_p(output_dir)

peer_roles = {
  "plant" => %w[vendor security],
  "vendor" => %w[plant],
  "security" => %w[plant]
}.freeze

peer_roles.each do |role, peers|
  host = inventory.fetch(role)
  interface = host.fetch("private_interface")
  peer_addresses = peers.map { |peer| inventory.fetch(peer).fetch("private_ip") }

  File.open(File.join(output_dir, "#{role}-secure.xml"), "w", 0o644) do |file|
    file.puts %(<?xml version="1.0" encoding="UTF-8"?>)
    file.puts %(<CycloneDDS xmlns="https://cdds.io/config">)
    file.puts %(  <Domain Id="any">)
    file.puts %(    <General>)
    file.puts %(      <Interfaces>)
    file.puts %(        <NetworkInterface name="#{CGI.escapeHTML(interface)}" multicast="false"/>)
    file.puts %(      </Interfaces>)
    file.puts %(      <AllowMulticast>false</AllowMulticast>)
    file.puts %(    </General>)
    file.puts %(    <Discovery>)
    file.puts %(      <ParticipantIndex>auto</ParticipantIndex>)
    file.puts %(      <MaxAutoParticipantIndex>99</MaxAutoParticipantIndex>)
    file.puts %(      <Peers>)
    peer_addresses.each do |address|
      file.puts %(        <Peer Address="#{CGI.escapeHTML(address)}"/>)
    end
    file.puts %(      </Peers>)
    file.puts %(    </Discovery>)
    file.puts %(    <Security>)
    file.puts %(      <Authentication>)
    file.puts %(        <Library path="dds_security_auth" initFunction="init_authentication" finalizeFunction="finalize_authentication"/>)
    file.puts %(        <IdentityCA>file:/etc/dagdds/security/trust/identity-ca-cert.pem</IdentityCA>)
    file.puts %(        <IdentityCertificate>file:/etc/dagdds/security/identity/participant-cert.pem</IdentityCertificate>)
    file.puts %(        <PrivateKey>file:/etc/dagdds/security/identity/participant-key.pem</PrivateKey>)
    file.puts %(      </Authentication>)
    file.puts %(      <Cryptographic>)
    file.puts %(        <Library path="dds_security_crypto" initFunction="init_crypto" finalizeFunction="finalize_crypto"/>)
    file.puts %(      </Cryptographic>)
    file.puts %(      <AccessControl>)
    file.puts %(        <Library path="dds_security_ac" initFunction="init_access_control" finalizeFunction="finalize_access_control"/>)
    file.puts %(        <PermissionsCA>file:/etc/dagdds/security/trust/permissions-ca-cert.pem</PermissionsCA>)
    file.puts %(        <Governance>file:/etc/dagdds/security/policy/governance.p7s</Governance>)
    file.puts %(        <Permissions>file:/etc/dagdds/security/policy/permissions.p7s</Permissions>)
    file.puts %(      </AccessControl>)
    file.puts %(    </Security>)
    file.puts %(  </Domain>)
    file.puts %(</CycloneDDS>)
  end

  puts "Generated #{role}: interface=#{interface}, peers=#{peer_addresses.join(",")}"
end
