#!/usr/bin/perl
# Apply an action from index.cgi, edit.cgi or grants.cgi.
#
# - Only POST is accepted; Webmin's own referer check protects against CSRF.
# - Destructive actions (new credentials, remove) ask for confirmation first.
# - After enable/reset the new credentials are shown exactly once. They are
#   not stored anywhere in clear text, so this page is the only chance to
#   copy them. On a phone, the authenticator link opens the app directly.

require './mailmcp-lib.pl';
&ReadParse();
&error_setup($text{'save_err'});
$ENV{'REQUEST_METHOD'} eq 'POST' || &error($text{'save_epost'});

my $act = $in{'action'};
my ($ok, $res);
my $login = $in{'login'};

if ($act eq 'enable') {
	my ($user, $email) = split(/\t/, $in{'mailbox'}, 2);
	&valid_login($user) && $email =~ /^[^\s@]+@[^\s@]+$/ || &error($text{'edit_elogin'});
	$in{'send_mode'} =~ /^(off|confirm|direct)$/ || &error("send_mode");
	($ok, $res) = &run_admin('enable', $user, '--email', $email, '--send-mode', $in{'send_mode'},
				 $in{'allow_write'} ? () : ('--read-only'));
	$login = $user;
	}
else {
	&valid_login($login) || &error($text{'edit_elogin'});
	if ($act eq 'set') {
		$in{'send_mode'} =~ /^(off|confirm|direct)$/ || &error("send_mode");
		($ok, $res) = &run_admin('set', $login, '--send-mode', $in{'send_mode'},
			'--write', $in{'allow_write'} ? 'on' : 'off', '--enabled', $in{'enabled'} ? 'on' : 'off');
		}
	elsif ($act eq 'reset') {
		if (!$in{'confirm'}) {
			&ui_print_header(undef, $text{'edit_reset'}, "");
			print &ui_confirmation_form("save.cgi", $text{'save_rusure'},
				[ [ 'action', 'reset' ], [ 'login', $login ] ], [ [ 'confirm', $text{'edit_reset'} ] ]);
			&ui_print_footer("edit.cgi?login=".&urlize($login), $text{'edit_return'});
			exit;
			}
		($ok, $res) = &run_admin('reset-credentials', $login);
		}
	elsif ($act eq 'revoke') {
		($ok, $res) = &run_admin('revoke', '--login', $login);
		}
	elsif ($act eq 'revoke_grant') {
		$in{'grant'} =~ /^[A-Za-z0-9_\-]+$/ || &error("grant");
		($ok, $res) = &run_admin('revoke', '--grant', $in{'grant'});
		}
	elsif ($act eq 'remove') {
		if (!$in{'confirm'}) {
			&ui_print_header(undef, $text{'edit_remove'}, "");
			print &ui_confirmation_form("save.cgi", $text{'save_rmsure'},
				[ [ 'action', 'remove' ], [ 'login', $login ] ], [ [ 'confirm', $text{'edit_remove'} ] ]);
			&ui_print_footer("edit.cgi?login=".&urlize($login), $text{'edit_return'});
			exit;
			}
		($ok, $res) = &run_admin('remove', $login);
		}
	else {
		&error("action");
		}
	}
$ok || &error("<pre>".&html_escape($res)."</pre>");
&webmin_log($act, "mailbox", $login);

if (ref($res) eq 'HASH' && $res->{'password'}) {
	# Show the new credentials once
	&ui_print_header(&html_escape($res->{'email'}), $text{'cred_title'}, "");
	print "<p>$text{'cred_once'}</p>";
	print &ui_table_start($text{'cred_title'}, undef, 2);
	print &ui_table_row($text{'col_email'}, "<tt>".&html_escape($res->{'email'})."</tt>");
	print &ui_table_row($text{'cred_password'}, "<tt style='font-size:1.3em'>".&html_escape($res->{'password'})."</tt>");
	if ($res->{'totp_qr_svg_base64'} =~ /^[A-Za-z0-9+\/=]+$/) {
		# QR code rendered by vmmcp-admin; scan it with the authenticator app.
		print &ui_table_row($text{'cred_qr'},
			"<img alt='QR' style='background:#fff;padding:8px' src='data:image/svg+xml;base64,$res->{'totp_qr_svg_base64'}'>".
			"<br><small>$text{'cred_qr_help'}</small>");
		}
	print &ui_table_row($text{'cred_totp'},
		"<tt style='font-size:1.2em'>".&html_escape($res->{'totp_secret_grouped'} || $res->{'totp_secret'})."</tt>".
		"<br><small>$text{'cred_totp_chars'}</small>");
	print &ui_table_row($text{'cred_totp_link'},
		"<a href='".&html_escape($res->{'totp_uri'})."'>$text{'cred_totp_open'}</a><br><small>$text{'cred_totp_help'}</small>");
	print &ui_table_end();
	print "<p>$text{'cred_next'}</p>";
	&ui_print_footer("", $text{'index_return'});
	exit;
	}
&redirect($act eq 'remove' || $act eq 'revoke_grant' ? "" : "edit.cgi?login=".&urlize($login));
