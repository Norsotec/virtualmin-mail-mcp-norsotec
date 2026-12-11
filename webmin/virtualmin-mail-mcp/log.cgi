#!/usr/bin/perl
# Audit log (newest last). Contains no message contents.

require './mailmcp-lib.pl';
&ReadParse();
my $n = $in{'lines'} =~ /^\d+$/ ? $in{'lines'} : 200;
my ($ok, $lines) = &run_admin('log', '--lines', $n);
$ok || &error(&html_escape($lines));
&ui_print_header(undef, $text{'log_title'}, "");
print "<pre style='white-space:pre-wrap'>".&html_escape(join("\n", @$lines))."</pre>";
&ui_print_footer("", $text{'index_return'});
