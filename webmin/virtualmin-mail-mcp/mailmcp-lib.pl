# mailmcp-lib.pl - helpers for the Mail MCP Webmin module.
# All state lives in the Python service; this module only calls vmmcp-admin.

BEGIN { push(@INC, ".."); };
use WebminCore;
&init_config();

# run_admin(arg, ...) -> (ok, decoded-json-or-error-text)
sub run_admin
{
my @args = @_;
my $cmd = join(" ", map { quotemeta($_) } ($config{'admin_cmd'}, '--json', @args));
my $out = &backquote_command("$cmd 2>&1");
my $rv = $?;
if ($rv) {
	return (0, $out);
	}
my $data = eval { &convert_from_json($out) };
return $@ ? (0, $out) : (1, $data);
}

# list_virtualmin_mailboxes() -> list of { user, email, dom }
sub list_virtualmin_mailboxes
{
my @rv;
return @rv if (!&foreign_installed("virtual-server"));
&foreign_require("virtual-server");
foreach my $d (sort { $a->{'dom'} cmp $b->{'dom'} } &virtual_server::list_domains()) {
	next if (!$d->{'mail'});
	foreach my $u (&virtual_server::list_domain_users($d, 0, 1, 1, 1)) {
		next if (!$u->{'email'});
		push(@rv, { 'user' => $u->{'user'}, 'email' => $u->{'email'},
			    'dom' => $d->{'dom'} });
		}
	}
return @rv;
}

sub service_status
{
my $s = &backquote_command("systemctl is-active ".quotemeta($config{'service_name'})." 2>/dev/null");
$s =~ s/\s+//g;
return $s || "unknown";
}

# check_login(login) - only allow names that exist as a Virtualmin mailbox
sub valid_login
{
my ($login) = @_;
return $login =~ /^[A-Za-z0-9._\-@+]+$/;
}

1;
