#!/usr/bin/perl
# Settings for one mailbox.

require './mailmcp-lib.pl';
&ReadParse();
&error_setup($text{'edit_err'});
&valid_login($in{'login'}) || &error($text{'edit_elogin'});
my ($ok, $list) = &run_admin('list');
$ok || &error(&html_escape($list));
my ($m) = grep { $_->{'login'} eq $in{'login'} } @$list;
$m || &error($text{'edit_elogin'});

&ui_print_header(&html_escape($m->{'email'}), $text{'edit_title'}, "");

print &ui_form_start("save.cgi", "post");
print &ui_hidden("action", "set");
print &ui_hidden("login", $m->{'login'});
print &ui_table_start($text{'edit_settings'}, undef, 2);
print &ui_table_row($text{'col_enabled'}, &ui_yesno_radio("enabled", $m->{'enabled'} ? 1 : 0));
print &ui_table_row($text{'col_write'}, &ui_yesno_radio("allow_write", $m->{'allow_write'} ? 1 : 0));
print &ui_table_row($text{'col_send'}, &ui_select("send_mode", $m->{'send_mode'},
	[ [ 'off', $text{'send_off'} ], [ 'confirm', $text{'send_confirm'} ], [ 'direct', $text{'send_direct'} ] ])
	."<br><small>$text{'edit_sendhelp'}</small>");
print &ui_table_end();
print &ui_form_end([ [ undef, $text{'save'} ] ]);

print &ui_hr();
print &ui_buttons_start();
print &ui_buttons_row("save.cgi", $text{'edit_reset'}, $text{'edit_resetdesc'},
	&ui_hidden("action", "reset").&ui_hidden("login", $m->{'login'}));
print &ui_buttons_row("save.cgi", $text{'edit_revoke'}, $text{'edit_revokedesc'},
	&ui_hidden("action", "revoke").&ui_hidden("login", $m->{'login'}));
print &ui_buttons_row("save.cgi", $text{'edit_remove'}, $text{'edit_removedesc'},
	&ui_hidden("action", "remove").&ui_hidden("login", $m->{'login'}));
print &ui_buttons_end();

&ui_print_footer("", $text{'index_return'});
