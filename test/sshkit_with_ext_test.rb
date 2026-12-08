require "test_helper"

class SshkitWithExtKnownHostsTest < ActiveSupport::TestCase
  HostKeySession = Struct.new(:host_keys, :port, :peer)

  setup do
    @key = OpenSSL::PKey::EC.generate("prime256v1")
    @other_key = OpenSSL::PKey::EC.generate("prime256v1")
    @dir = Dir.mktmpdir
    @known_hosts = File.join(@dir, "known_hosts")
  end

  teardown do
    FileUtils.remove_entry(@dir)
  end

  test "revoked host key is refused" do
    write_known_hosts "@revoked 1.1.1.1 #{entry(@key)}"

    assert_raises(Net::SSH::HostKeyRevoked) { verify(@key) }
    assert_equal 1, File.readlines(@known_hosts).size, "revoked key must not be remembered"
  end

  test "revoked host key is refused even when also pinned" do
    write_known_hosts "1.1.1.1 #{entry(@key)}", "@revoked * #{entry(@key)}"

    assert_raises(Net::SSH::HostKeyRevoked) { verify(@key) }
  end

  test "pinned host key is accepted" do
    write_known_hosts "1.1.1.1 #{entry(@key)}", "@revoked * #{entry(@other_key)}"

    assert verify(@key)
  end

  test "unknown host key is still accepted and remembered" do
    write_known_hosts "@revoked 2.2.2.2 #{entry(@key)}"

    assert verify(@key)
    assert_match "1.1.1.1", File.read(@known_hosts)
  end

  private
    def entry(key)
      "#{key.ssh_type} #{[ key.to_blob ].pack("m0")}"
    end

    def write_known_hosts(*lines)
      File.write(@known_hosts, lines.join("\n") + "\n")
    end

    def verify(key)
      host_keys = SSHKit::Backend::Netssh::KnownHosts.new.search_for("1.1.1.1", user_known_hosts_file: @known_hosts, global_known_hosts_file: [])
      session = HostKeySession.new(host_keys, 22, { ip: "1.1.1.1" })

      Net::SSH::Verifiers::AcceptNewOrLocalTunnel.new.verify(session: session, key: key, fingerprint: "test")
    end
end
