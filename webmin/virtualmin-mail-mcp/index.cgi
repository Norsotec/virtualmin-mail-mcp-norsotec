#!/usr/bin/perl
# Main page: service status, mailboxes with AI access, and a form to give
# another Virtualmin mailbox access.

require './mailmcp-lib.pl';
&ReadParse();
&ui_print_header(undef, $text{'index_title'}, "", undef, 1, 1);

my $status = &service_status();
print &ui_table_start($text{'index_service'}, undef, 2);
print &ui_table_row($text{'index_status'},
	$status eq 'active' ? "<b>$text{'index_running'}</b>" : "<font color=red>".&html_escape($status)."</font>");
my $bstatus = &service_status('virtualmin-mail-mcp-blocklist.path');
print &ui_table_row($text{'index_blocklist'},
	$bstatus eq 'active' ? "<b>$text{'index_running'}</b>" : "<font color=red>".&html_escape($bstatus)."</font>");
my ($cok, $cfg) = &run_admin('show-config');
if ($cok) {
	print &ui_table_row($text{'index_url'}, "<tt>".&html_escape($cfg->{'public_url'})."/mcp</tt>");
	print &ui_table_row($text{'index_redirects'}, join("<br>", map { "<tt>".&html_escape($_)."</tt>" } @{$cfg->{'allowed_redirect_uris'}}));
	}
print &ui_table_end();

my ($ok, $list) = &run_admin('list');
if (!$ok) {
	print "<p><font color=red>$text{'index_err'}</font><pre>".&html_escape($list)."</pre></p>";
	&ui_print_footer("/", $text{'index'});
	exit;
	}

print &ui_subheading($text{'index_enabled'});
my @rows;
foreach my $m (@$list) {
	push(@rows, [
		&ui_link("edit.cgi?login=".&urlize($m->{'login'}), &html_escape($m->{'email'})),
		&html_escape($m->{'login'}),
		$m->{'enabled'} ? $text{'yes'} : "<font color=red>$text{'no'}</font>",
		$m->{'allow_write'} ? $text{'yes'} : $text{'no'},
		$text{'send_'.$m->{'send_mode'}},
		&ui_link("grants.cgi?login=".&urlize($m->{'login'}), $m->{'active_grants'}),
		]);
	}
print &ui_columns_table([ $text{'col_email'}, $text{'col_login'}, $text{'col_enabled'},
			  $text{'col_write'}, $text{'col_send'}, $text{'col_grants'} ],
			100, \@rows, undef, 0, undef, $text{'index_none'});

# Enable form: pick from Virtualmin mailboxes that are not enabled yet
my %have = map { $_->{'login'}, 1 } @$list;
my @opts = map { [ $_->{'user'}."\t".$_->{'email'}, $_->{'email'} ] }
	   grep { !$have{$_->{'user'}} } &list_virtualmin_mailboxes();
print &ui_subheading($text{'index_add'});
if (@opts) {
	print &ui_form_start("save.cgi", "post");
	print &ui_hidden("action", "enable");
	print &ui_table_start(undef, undef, 2);
	print &ui_table_row($text{'col_email'}, &ui_select("mailbox", undef, \@opts));
	print &ui_table_row($text{'col_send'}, &ui_select("send_mode", "off",
		[ [ 'off', $text{'send_off'} ], [ 'confirm', $text{'send_confirm'} ], [ 'direct', $text{'send_direct'} ] ]));
	print &ui_table_row($text{'col_write'}, &ui_yesno_radio("allow_write", 1));
	print &ui_table_end();
	print &ui_form_end([ [ undef, $text{'index_enable'} ] ]);
	}
else {
	print "<p>$text{'index_nomore'}</p>";
	}

print &ui_hr();
print &ui_link("grants.cgi", $text{'grants_all'})." | ".&ui_link("log.cgi", $text{'log_title'});
&ui_print_footer("/", $text{'index'});
