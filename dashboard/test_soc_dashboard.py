# Copyright (c) 2026 Gabriele Di Lallo
# SPDX-License-Identifier: AGPL-3.0-only
import json
from pathlib import Path
import tempfile
import unittest
from soc_dashboard import generate, load_reports, render, collect_stats


def report(case='case-test', name='TEST-001', status='checks_passed'):
    return {'report_schema_version':'0.7', 'metadata':{'case_id':case,'case_name':name,'title':'Test case','detection_time_utc':'2026-01-01T00:00:00Z','detection_severity':'medium','source_ip':'192.0.2.1','destination_ip':'192.0.2.2'}, 'analysis_status':status,'review_status':'pending_human_review','observed_facts':{name:{'original_evidence_records':2}},'correlation_context':{'kind':'single_detection','members':[{'alert_name':name}]},'ai_recommended_action':'Review logs.'}


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root/'state'
        (self.state/'cases').mkdir(parents=True)
        self.output = self.root/'dashboard.html'

    def write(self, data, ready=True):
        folder = self.state/'cases'/data['metadata']['case_id']
        folder.mkdir()
        (folder/'case_report.json').write_text(json.dumps(data),encoding='utf-8')
        if ready:
            (folder/'ready.json').write_text('{}',encoding='utf-8')
        return folder

    def test_read_only(self):
        self.write(report())
        before = {p:p.read_bytes() for p in self.state.rglob('*') if p.is_file()}
        self.assertEqual(generate(self.state,self.output),(1,0))
        self.assertEqual(before,{p:p.read_bytes() for p in self.state.rglob('*') if p.is_file()})
        self.assertIn('TEST-001',self.output.read_text(encoding='utf-8'))

    def test_escaping(self):
        r = report(name='<script>alert(1)</script>')
        r['metadata']['title'] = '<img src=x onerror=alert(1)>'
        r['ai_recommended_action'] = '</p><svg onload=alert(1)>'
        r['original_measurements'] = {'path':'<iframe src="https://example.test">'}
        r['mitre_attack_by_detection'] = {'x':{'status':'<script>','techniques':[{'technique_id':'T1','url':'javascript:alert(1)'}]}}
        page = render([r], ['<script>warning</script>'])
        for tag in ('<script>','<img','<svg','<iframe','href="javascript:'):
            self.assertNotIn(tag,page)
        self.assertIn('&lt;script&gt;',page)
        self.assertIn('Content-Security-Policy',page)

    def test_empty(self):
        self.assertEqual(generate(self.state,self.output),(0,0))
        self.assertIn('Empty results do not prove',self.output.read_text(encoding='utf-8'))

    def test_missing_state(self):
        with self.assertRaises(ValueError):
            generate(self.root/'missing',self.output)

    def test_unready_and_invalid(self):
        self.write(report('case-unready'),False)
        bad = self.write(report('case-bad'))
        (bad/'case_report.json').write_text('{',encoding='utf-8')
        self.write(report())
        self.assertEqual(generate(self.state,self.output),(1,2))
        self.assertIn('Some reports could not be loaded',self.output.read_text(encoding='utf-8'))

    def test_correlation(self):
        r=report()
        r['correlation_context']={'kind':'possible_reconnaissance','gap_seconds':'6.88','shared_capture':True,'members':[{'alert_name':'PORT-SCAN-001'},{'alert_name':'SERVICE-001'}]}
        self.write(r)
        page=render(*load_reports(self.state))
        self.assertIn('Detection Members</div><strong>2</strong>',page)
        self.assertIn('Correlated Cases</div><strong>1</strong>',page)
        self.assertIn('6.88',page)

    def test_output_guard(self):
        with self.assertRaises(ValueError):
            generate(self.state,self.state/'dashboard.html')
        with self.assertRaises(ValueError):
            generate(self.state,self.root/'dashboard.json')

    def test_non_success_status(self):
        r=report(status='input_rejected')
        r['review_status']='input_review_required'
        r['ai_recommended_action']=None
        page=render([r],[])
        self.assertIn('AI Validation Passed</div><strong>0</strong>',page)
        self.assertIn('No recommendation available.',page)
        self.assertIn('input_rejected',page)

    def test_graphical_layout_and_status(self):
        page=render([report()],[])
        self.assertNotIn('snapshot',page.lower())
        self.assertLess(page.index('id="attack"'),page.index('id="overview"'))
        self.assertLess(page.index('id="overview"'),page.index('id="cases"'))
        self.assertIn('AI Validation Passed',page)
        self.assertIn('Awaiting Analyst Review',page)
        self.assertIn('checks_passed',page)
        self.assertIn('Regenerate this page',page)
        self.assertIn('not confirmation of factual accuracy',page)

    def test_mitre_member_counts(self):
        r=report()
        r['correlation_context']={'kind':'possible_reconnaissance','members':[{'alert_name':'PORT-SCAN-001'},{'alert_name':'SERVICE-001'},{'alert_name':'ICMP-001'},{'alert_name':'OTHER'}]}
        t={'technique_id':'T1046','technique_name':'Network Service Discovery','tactic_name':'Discovery','tactic_id':'TA0007'}
        r['mitre_attack_by_detection']={'PORT-SCAN-001':{'status':'candidate','techniques':[t,t]},'SERVICE-001':{'status':'candidate','techniques':[t]},'ICMP-001':{'status':'not_mapped','techniques':[]}}
        total, detections, techniques, names, states=collect_stats([r])
        self.assertEqual(total,4)
        self.assertEqual(techniques,{'T1046':2})
        self.assertEqual(states,{'Candidate mapping':2,'Not mapped':1,'Not available':1})
        page=render([r],[])
        self.assertIn('width:50.0%',page)
        self.assertIn('Network Service Discovery',page)

    def test_untrusted_css_and_links(self):
        r=report()
        r['metadata']['detection_severity']='medium" onclick="alert(1)'
        r['correlation_context']['members']=[{'alert_name':'<img onerror=alert(1)>'}]
        r['mitre_attack_by_detection']={'<img onerror=alert(1)>':{'status':'candidate','techniques':[{'technique_id':'<script>','technique_name':'<img src=x>','tactic_name':'<iframe>','tactic_id':'T1'}]}}
        page=render([r],[])
        self.assertNotIn('<img',page)
        self.assertNotIn('<script>',page)
        self.assertNotIn('<iframe>',page)
        self.assertNotIn(' onclick="',page)

    def test_evidence_handling_clean(self):
        r = report()
        r['input_integrity_issues'] = []
        r['ai_input_scope'] = 'aggregate_facts_and_validated_network_identifiers'
        r['evidence_notices'] = [{'kind':'aggregate_only','message':'Original evidence remains in case_original.json.'}]
        r['ai_review_notice'] = 'AI suggestions are untrusted and require analyst review.'
        page = render([r], [])
        for value in ('Data Integrity &amp; Evidence Handling', 'No issues detected',
                      'Aggregated facts &amp; validated network identifiers', 'Retention indicated by the report',
                      'AI Recommended Action', 'Analyst review required. No response is executed.',
                      'Evidence handling details', 'Input integrity details'):
            self.assertIn(value, page)
        self.assertNotIn('untrusted', page.lower())

    def test_evidence_handling_issues_and_escaping(self):
        r = report(status='input_rejected')
        r['input_integrity_issues'] = [{'message':'<script>bad</script>'}]
        r['ai_input_scope'] = '<img src=x>'
        r['evidence_notices'] = [{'kind':'other','message':'<svg onload=alert(1)>'}]
        page = render([r], [])
        self.assertIn('1 issue(s) reported', page)
        self.assertNotIn('No issues detected', page)
        self.assertNotIn('<script>', page)
        self.assertNotIn('<img', page)
        self.assertNotIn('<svg', page)
        self.assertIn('&lt;script&gt;', page)

    def test_evidence_handling_missing(self):
        page = render([report()], [])
        self.assertNotIn('No issues detected', page)
        self.assertIn('The report does not specify the AI evidence scope.', page)
        self.assertIn('file presence is not checked here', page)


if __name__=='__main__':
    unittest.main()
