# mailmcp-lib.pl - helpers for the Mail MCP Webmin module.
#
# Design: this module holds no state and no logic of its own. Every action is
# a call to the `vmmcp-admin` command with --json, so the Webmin GUI and the
# command line always behave identically, and all security-relevant code lives
# in one place (the Python service).

BEGIN { push(@INC, ".."); };
use WebminCore;
&init_config();

# run_admin(arg, ...) -> (ok, decoded-json-or-error-text)
# Every argument is shell-quoted with quotemeta, so values from the form can
# never be interpreted by the shell.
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
# All mail users of all Virtualmin domains that have a primary address.
# Used to fill the "enable a mailbox" drop-down.
sub list_virtualmin_mailboxes
{
my @rv;
return @rv if (!&foreign_installed("virtual-server"));
&foreign_require("virtual-server");
foreach my $d (sort { $a->{'dom'} cmp $b->{'dom'} } &virtual_server::list_domains()) {
	next if (!$d->{'mail'});
	# Arguments: domain, skip-unix, no-virtusers, no-quotas, no-dbs.
	# Virtusers must be loaded, they are what fills in {'email'}.
	foreach my $u (&virtual_server::list_domain_users($d, 0, 0, 1, 1)) {
		next if (!$u->{'email'});
		push(@rv, { 'user' => $u->{'user'}, 'email' => $u->{'email'},
			    'dom' => $d->{'dom'} });
		}
	}
return @rv;
}

# service_status([unit]) - "active", "inactive", ... of the service (or another unit)
sub service_status
{
my ($unit) = @_;
$unit ||= $config{'service_name'};
my $s = &backquote_command("systemctl is-active ".quotemeta($unit)." 2>/dev/null");
$s =~ s/\s+//g;
return $s || "unknown";
}

# valid_login(login) - syntax check for login names coming from a form.
# (Whether the mailbox exists is checked by vmmcp-admin.)
sub valid_login
{
my ($login) = @_;
return $login =~ /^[A-Za-z0-9._\-@+]+$/;
}

1;
