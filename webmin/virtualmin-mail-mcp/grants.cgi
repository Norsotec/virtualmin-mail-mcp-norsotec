#!/usr/bin/perl
# Active AI connections (OAuth grants), with revoke buttons.

require './mailmcp-lib.pl';
&ReadParse();
my @args = ('grants');
if ($in{'login'}) {
	&valid_login($in{'login'}) || &error($text{'edit_elogin'});
	push(@args, $in{'login'});
	}
my ($ok, $list) = &run_admin(@args);
$ok || &error(&html_escape($list));
&ui_print_header($in{'login'} ? &html_escape($in{'login'}) : undef, $text{'grants_title'}, "");

my @rows;
foreach my $g (@$list) {
	push(@rows, [
		&html_escape($g->{'login'}),
		&html_escape($g->{'client_name'} || $g->{'client_id'}),
		&make_date($g->{'created'}),
		&make_date($g->{'last_used'}),
		&html_escape($g->{'last_ip'}),
		&ui_form_start("save.cgi", "post").&ui_hidden("action", "revoke_grant").
		  &ui_hidden("login", $g->{'login'}).&ui_hidden("grant", $g->{'id'}).
		  &ui_submit($text{'grants_revoke'}).&ui_form_end(),
		]);
	}
print &ui_columns_table([ $text{'col_login'}, $text{'grants_client'}, $text{'grants_created'},
			  $text{'grants_used'}, $text{'grants_ip'}, "" ],
			100, \@rows, undef, 0, undef, $text{'grants_none'});
&ui_print_footer("", $text{'index_return'});
