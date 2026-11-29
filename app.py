from __future__ import annotations
import sys, json, traceback
from pathlib import Path
from collections import Counter
from datetime import datetime

from PySide6.QtCore import Qt
from PySide6.QtGui import QFont, QIcon, QDesktopServices
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QFrame, QStackedWidget, QFileDialog, QTextEdit, QLineEdit,
    QMessageBox, QSpinBox, QTableWidget, QTableWidgetItem, QHeaderView,
    QProgressBar, QGroupBox, QFormLayout
)

BASE = Path(__file__).resolve().parent
for folder in [
    BASE / 'MR-DOTEXE-LogAnalyzer', BASE / 'MR-DOTEXE-FileIntegrity',
    BASE / 'MR-DOTEXE-NetworkMonitor', BASE / 'MR-DOTEXE-PhishingDetector',
    BASE / 'MR-DOTEXE-PasswordAudit'
]:
    sys.path.insert(0, str(folder))

from log_analyzer import parse_log
from file_integrity import build_manifest, verify
from network_monitor import collect
from phishing_detector import analyze_url
from password_audit import assess

APP_NAME = 'MR.DOTEXE SECURITY SUITE'
COPYRIGHT = '© 2026 MR.DOTEXE. All rights reserved. No license is granted without prior written permission.'
LOGO_URL = 'https://i.postimg.cc/bwtc5xcX/Mr-EXE-transparent.webp'
GITHUB = 'https://github.com/MrDotExe'

STYLE = '''
QWidget { background:#0b0d12; color:#e8eaf0; font-family:Segoe UI; font-size:13px; }
QFrame#Sidebar { background:#10131b; border-right:1px solid #252a36; }
QLabel#Brand { color:#ffffff; font-size:21px; font-weight:900; letter-spacing:1px; }
QLabel#Accent { color:#f04452; font-size:11px; font-weight:800; letter-spacing:3px; }
QLabel#PageTitle { font-size:25px; font-weight:800; color:#ffffff; }
QLabel#Muted { color:#9299a8; }
QPushButton { background:#1a1f2b; color:#e8eaf0; border:1px solid #2c3342; border-radius:8px; padding:10px 14px; font-weight:650; }
QPushButton:hover { background:#252c3b; border-color:#f04452; }
QPushButton:pressed { background:#351820; }
QPushButton#Primary { background:#d93445; border:1px solid #f04452; color:white; }
QPushButton#Primary:hover { background:#f04452; }
QPushButton#Nav { text-align:left; padding:13px 14px; background:transparent; border:0; border-radius:8px; color:#aeb5c3; }
QPushButton#Nav:hover, QPushButton#Nav:checked { background:#28171e; color:#ffffff; border-left:3px solid #f04452; }
QFrame#Panel, QGroupBox { background:#121620; border:1px solid #252c3a; border-radius:12px; }
QGroupBox { margin-top:12px; padding:14px; font-weight:700; }
QGroupBox::title { subcontrol-origin:margin; left:12px; padding:0 5px; color:#f04452; }
QLineEdit, QTextEdit, QSpinBox { background:#090b10; border:1px solid #303747; border-radius:8px; padding:9px; selection-background-color:#d93445; }
QLineEdit:focus, QTextEdit:focus, QSpinBox:focus { border:1px solid #f04452; }
QTableWidget { background:#0e1118; alternate-background-color:#141925; gridline-color:#252c3a; border:1px solid #252c3a; border-radius:8px; }
QHeaderView::section { background:#1a202c; color:#cbd1dc; padding:8px; border:0; font-weight:700; }
QProgressBar { background:#242a37; border:0; border-radius:5px; text-align:center; height:10px; }
QProgressBar::chunk { background:#e34252; border-radius:5px; }
QScrollBar:vertical { background:#0b0d12; width:10px; }
QScrollBar::handle:vertical { background:#343b4b; border-radius:5px; min-height:25px; }
'''

def panel():
    f=QFrame(); f.setObjectName('Panel'); return f

def heading(title, subtitle):
    w=QWidget(); l=QVBoxLayout(w); l.setContentsMargins(0,0,0,14)
    t=QLabel(title); t.setObjectName('PageTitle'); s=QLabel(subtitle); s.setObjectName('Muted')
    l.addWidget(t); l.addWidget(s); return w

def output_box():
    x=QTextEdit(); x.setReadOnly(True); x.setMinimumHeight(210); x.setPlaceholderText('Results will appear here...'); return x

def show_error(parent, exc):
    QMessageBox.critical(parent, 'Operation failed', f'{exc}\n\n{traceback.format_exc(limit=2)}')

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle(APP_NAME); self.resize(1180,760); self.setMinimumSize(960,640)
        root=QWidget(); row=QHBoxLayout(root); row.setContentsMargins(0,0,0,0); row.setSpacing(0)
        side=QFrame(); side.setObjectName('Sidebar'); side.setFixedWidth(245); sl=QVBoxLayout(side); sl.setContentsMargins(18,24,18,18); sl.setSpacing(9)
        logo=QLabel('MR.'); logo.setObjectName('Brand'); sl.addWidget(logo)
        brand=QLabel('DOTEXE'); brand.setObjectName('Accent'); sl.addWidget(brand)
        desc=QLabel('DEFENSIVE SECURITY TOOLKIT'); desc.setObjectName('Muted'); desc.setWordWrap(True); sl.addWidget(desc); sl.addSpacing(20)
        self.stack=QStackedWidget(); self.nav=[]
        pages=[('Overview',self.overview_page),('Log Analyzer',self.log_page),('File Integrity',self.file_page),('Network Monitor',self.network_page),('Phishing Detector',self.phishing_page),('Password Audit',self.password_page)]
        for i,(name,fn) in enumerate(pages):
            b=QPushButton(name); b.setObjectName('Nav'); b.setCheckable(True); b.clicked.connect(lambda checked,idx=i:self.switch(idx)); sl.addWidget(b); self.nav.append(b); self.stack.addWidget(fn())
        sl.addStretch(1)
        gh=QPushButton('↗  Open GitHub Profile'); gh.clicked.connect(lambda: QDesktopServices.openUrl(__import__('PySide6.QtCore', fromlist=['QUrl']).QUrl(GITHUB))); sl.addWidget(gh)
        logo_link=QLabel(f'<a style="color:#f04452" href="{LOGO_URL}">View MR.DOTEXE logo asset</a>'); logo_link.setOpenExternalLinks(True); sl.addWidget(logo_link)
        cr=QLabel('MR.DOTEXE\nPRIVATE PROJECT • 2026'); cr.setObjectName('Muted'); cr.setWordWrap(True); sl.addWidget(cr)
        main=QFrame(); ml=QVBoxLayout(main); ml.setContentsMargins(26,24,26,20); ml.addWidget(self.stack,1)
        footer=QLabel(COPYRIGHT); footer.setObjectName('Muted'); footer.setAlignment(Qt.AlignCenter); ml.addWidget(footer)
        row.addWidget(side); row.addWidget(main,1); self.setCentralWidget(root); self.switch(0)

    def switch(self, idx):
        self.stack.setCurrentIndex(idx)
        for i,b in enumerate(self.nav): b.setChecked(i==idx)

    def overview_page(self):
        w=QWidget(); l=QVBoxLayout(w); l.addWidget(heading('Security Suite','A local-first collection of defensive utilities by MR.DOTEXE.'))
        hero=panel(); hl=QVBoxLayout(hero); hl.setContentsMargins(22,20,22,20)
        a=QLabel('CONTROL YOUR SECURITY.'); a.setStyleSheet('font-size:24px;font-weight:900;color:#fff;')
        b=QLabel('Five focused tools. One desktop workspace.'); b.setObjectName('Muted')
        hl.addWidget(a); hl.addWidget(b); hl.addSpacing(8)
        tiles=QHBoxLayout()
        for n,v in [('01','LOG ANALYZER'),('02','FILE INTEGRITY'),('03','NETWORK'),('04','PHISHING'),('05','PASSWORD')]:
            box=QFrame(); box.setObjectName('Panel'); q=QVBoxLayout(box); num=QLabel(n); num.setStyleSheet('color:#f04452;font-weight:900;font-size:18px;'); lab=QLabel(v); lab.setStyleSheet('font-size:10px;font-weight:800;'); q.addWidget(num); q.addWidget(lab); tiles.addWidget(box)
        hl.addLayout(tiles); l.addWidget(hero)
        note=QLabel('LOCAL-FIRST DESIGN  •  No remote URL visits  •  Passwords are not saved or transmitted  •  Network view is read-only')
        note.setWordWrap(True); note.setObjectName('Muted'); l.addWidget(note); l.addStretch(1)
        return w

    def log_page(self):
        w=QWidget(); l=QVBoxLayout(w); l.addWidget(heading('Log Analyzer','Inspect SSH / authentication logs for repeated failed sign-in attempts.'))
        bar=QHBoxLayout(); self.log_path=QLineEdit(str(BASE/'MR-DOTEXE-LogAnalyzer'/'sample_auth.log')); pick=QPushButton('Browse'); pick.clicked.connect(self.pick_log); self.log_threshold=QSpinBox(); self.log_threshold.setRange(1,1000); self.log_threshold.setValue(5)
        run=QPushButton('Analyze log'); run.setObjectName('Primary'); run.clicked.connect(self.run_log); bar.addWidget(self.log_path,1); bar.addWidget(pick); bar.addWidget(QLabel('Threshold')); bar.addWidget(self.log_threshold); bar.addWidget(run); l.addLayout(bar)
        self.log_out=output_box(); l.addWidget(self.log_out,1); return w
    def pick_log(self):
        p,_=QFileDialog.getOpenFileName(self,'Select authentication log','','Log files (*.log *.txt);;All files (*)')
        if p:self.log_path.setText(p)
    def run_log(self):
        try:
            fails,succ,unparsed=parse_log(self.log_path.text()); counts=Counter(x['ip'] for x in fails); th=self.log_threshold.value()
            lines=[f'LOG ANALYSIS COMPLETE  |  {datetime.now():%Y-%m-%d %H:%M:%S}','',f'Failed events: {len(fails)}',f'Successful events: {len(succ)}',f'Unparsed suspicious lines: {unparsed}',f'Flagged source IPs (threshold {th}):']
            flagged=[(ip,n) for ip,n in counts.most_common() if n>=th]
            lines += [f'  [{"HIGH" if n>=th*2 else "MEDIUM"}] {ip} — {n} failures' for ip,n in flagged] or ['  No IP reached the configured threshold.']
            lines += ['', 'Note: A threshold alert is an investigative lead, not proof of malicious activity.']; self.log_out.setPlainText('\n'.join(lines))
        except Exception as e: show_error(self,e)

    def file_page(self):
        w=QWidget(); l=QVBoxLayout(w); l.addWidget(heading('File Integrity','Create and verify SHA-256 baselines for a folder you own or administer.'))
        row=QHBoxLayout(); self.fi_folder=QLineEdit(str(BASE/'MR-DOTEXE-FileIntegrity'/'demo_files')); self.fi_folder.setPlaceholderText('Folder to inspect'); pick=QPushButton('Choose folder'); pick.clicked.connect(self.pick_folder); row.addWidget(self.fi_folder,1); row.addWidget(pick); l.addLayout(row)
        actions=QHBoxLayout(); c=QPushButton('Create SHA-256 baseline'); c.setObjectName('Primary'); c.clicked.connect(self.create_manifest); v=QPushButton('Verify against manifest'); v.clicked.connect(self.verify_manifest); actions.addWidget(c); actions.addWidget(v); l.addLayout(actions)
        self.fi_out=output_box(); l.addWidget(self.fi_out,1); return w
    def pick_folder(self):
        p=QFileDialog.getExistingDirectory(self,'Choose folder',self.fi_folder.text())
        if p:self.fi_folder.setText(p)
    def create_manifest(self):
        try:
            folder=Path(self.fi_folder.text());
            if not folder.is_dir(): raise ValueError('Choose an existing folder first.')
            target,_=QFileDialog.getSaveFileName(self,'Save SHA-256 manifest',str(folder.parent/'integrity_manifest.json'),'JSON (*.json)')
            if not target:return
            data=build_manifest(folder); Path(target).write_text(json.dumps(data,indent=2),encoding='utf-8')
            self.fi_out.setPlainText(f'BASELINE CREATED\nFolder: {folder}\nFiles hashed: {len(data["files"])}\nAlgorithm: SHA-256\nManifest: {target}')
        except Exception as e: show_error(self,e)
    def verify_manifest(self):
        try:
            folder=Path(self.fi_folder.text())
            if not folder.is_dir(): raise ValueError('Choose an existing folder first.')
            manifest,_=QFileDialog.getOpenFileName(self,'Select manifest','','JSON (*.json)')
            if not manifest:return
            result=verify(folder,manifest); lines=[f'INTEGRITY CHECK — {folder}','']
            for key,values in result.items():
                lines.append(f'{key.upper()}: {len(values)}')
                lines += [f'  • {x}' for x in values[:100]]
            if not any(result.values()):lines.append('No differences detected.');
            else: lines.append('Review listed changes; a difference is not automatically malicious.')
            self.fi_out.setPlainText('\n'.join(lines))
        except Exception as e: show_error(self,e)

    def network_page(self):
        w=QWidget(); l=QVBoxLayout(w); l.addWidget(heading('Network Monitor','Read-only snapshot of local interfaces and active connections.'))
        b=QPushButton('Refresh local snapshot'); b.setObjectName('Primary'); b.clicked.connect(self.run_network); l.addWidget(b,0,Qt.AlignLeft)
        self.net_out=output_box(); l.addWidget(self.net_out,1); return w
    def run_network(self):
        try:
            d=collect(); lines=[f'HOST: {d["hostname"]}',f'DATA PROVIDER: {d["provider"]}','', 'NETWORK INTERFACES:']
            lines += [f'  {x.get("interface","host")}  {x["address"]}' for x in d['interfaces']] or ['  No interface addresses returned.']
            lines += ['',f'CONNECTIONS: {len(d["connections"])}']
            lines += [f'  {x["status"]:12} {x["local"]} -> {x["remote"]}  PID={x["pid"]}' for x in d['connections'][:100]]
            if d.get('note'):lines += ['', 'INFO: '+d['note']]
            self.net_out.setPlainText('\n'.join(lines))
        except Exception as e:show_error(self,e)

    def phishing_page(self):
        w=QWidget(); l=QVBoxLayout(w); l.addWidget(heading('Phishing Detector','Offline URL heuristics. Submitted URLs are analyzed as text and never opened.'))
        self.url_in=QTextEdit(); self.url_in.setPlaceholderText('Paste one URL per line…'); self.url_in.setMaximumHeight(130); l.addWidget(self.url_in)
        b=QPushButton('Analyze URLs'); b.setObjectName('Primary'); b.clicked.connect(self.run_phishing); l.addWidget(b,0,Qt.AlignLeft)
        self.ph_out=output_box(); l.addWidget(self.ph_out,1); return w
    def run_phishing(self):
        try:
            urls=[x.strip() for x in self.url_in.toPlainText().splitlines() if x.strip() and not x.lstrip().startswith('#')]
            if not urls: raise ValueError('Paste at least one URL.')
            lines=[]
            for u in urls[:500]:
                r=analyze_url(u); lines += [f'[{r["risk_level"]}] {r["input"]}',f'Risk score: {r["risk_score"]}/100 | Host: {r["normalized_host"]}']
                lines += [f'  • {x}' for x in r['findings']] or ['  • No configured heuristic matched.']
                lines.append('')
            lines.append('Heuristic only: a low score does not prove a URL is safe.')
            self.ph_out.setPlainText('\n'.join(lines))
        except Exception as e:show_error(self,e)

    def password_page(self):
        w=QWidget(); l=QVBoxLayout(w); l.addWidget(heading('Password Audit','Estimate password strength locally. The password is not stored or transmitted.'))
        form=QGroupBox('Local password check'); fl=QFormLayout(form); self.pw=QLineEdit(); self.pw.setEchoMode(QLineEdit.Password); self.pw.setPlaceholderText('Enter a test password'); self.pw.setMinimumWidth(360)
        self.pw_show=QPushButton('Show'); self.pw_show.setCheckable(True); self.pw_show.toggled.connect(lambda x:self.pw.setEchoMode(QLineEdit.Normal if x else QLineEdit.Password))
        pr=QHBoxLayout(); pr.addWidget(self.pw,1); pr.addWidget(self.pw_show); fl.addRow('Password',pr)
        run=QPushButton('Audit password'); run.setObjectName('Primary'); run.clicked.connect(self.run_password); fl.addRow('',run); l.addWidget(form)
        self.pw_score=QProgressBar(); self.pw_score.setRange(0,100); self.pw_score.setValue(0); l.addWidget(self.pw_score)
        self.pw_out=output_box(); l.addWidget(self.pw_out,1); return w
    def run_password(self):
        try:
            value=self.pw.text()
            if not value: raise ValueError('Enter a password to evaluate.')
            r=assess(value); self.pw_score.setValue(r['score'])
            lines=[f'RATING: {r["rating"]}',f'SCORE: {r["score"]}/100']
            if 'entropy' in r:lines.append(f'Rough character-set entropy estimate: {r["entropy"]} bits')
            lines += ['', 'RECOMMENDATIONS:']+[f'  • {x}' for x in r['findings']] or ['  • No configured warning.']
            lines += ['', 'Privacy: assessed in memory only; not saved or transmitted.']
            self.pw_out.setPlainText('\n'.join(lines)); self.pw.clear()
        except Exception as e:show_error(self,e)

if __name__ == '__main__':
    app=QApplication(sys.argv); app.setStyle('Fusion'); app.setStyleSheet(STYLE)
    win=MainWindow(); win.show(); sys.exit(app.exec())
