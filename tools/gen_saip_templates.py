#!/usr/bin/env python3
"""Generate the core's crates/euicc/src/saip/templates.rs

The SAIP (TCA eUICC Profile Package Interoperable Format) file templates are
taken from pySim's pySim/esim/saip/templates.py, which encodes the tables of
section 9 of the SAIP specification.  The file is *parsed* with the `ast`
module (it is never imported or executed).  The ASN.1 module
PE_Definitions-x.y.z.asn provides the order (= context tag number) of the
file fields within each PE type.

usage: gen_saip_templates.py --pysim /path/to/pysim [--out file.rs]
"""
import argparse
import ast
import copy
import difflib
import os
import re
import sys

# template class name -> ASN.1 PE type holding its files
PE_TYPE = {
    'FilesAtMF': 'PE-MF',
    'FilesCD': 'PE-CD',
    'FilesTelecom': 'PE-TELECOM',
    'FilesTelecomV2': 'PE-TELECOM',
    'FilesUsimMandatory': 'PE-USIM',
    'FilesUsimMandatoryV2': 'PE-USIM',
    'FilesUsimOptional': 'PE-OPT-USIM',
    'FilesUsimOptionalV2': 'PE-OPT-USIM',
    'FilesUsimOptionalV3': 'PE-OPT-USIM',
    'FilesUsimDfPhonebook': 'PE-PHONEBOOK',
    'FilesUsimDfGsmAccess': 'PE-GSM-ACCESS',
    'FilesUsimDf5GS': 'PE-DF-5GS',
    'FilesUsimDf5GSv2': 'PE-DF-5GS',
    'FilesUsimDf5GSv3': 'PE-DF-5GS',
    'FilesUsimDf5GSv4': 'PE-DF-5GS',
    'FilesUsimDfSaip': 'PE-DF-SAIP',
    'FilesDfSnpn': 'PE-DF-SNPN',
    'FilesDf5GProSe': 'PE-DF-5GPROSE',
    'FilesIotMandatory': 'PE-IoT',
    'FilesIotOptional': 'PE-OPT-IoT',
    'FilesIsimMandatory': 'PE-ISIM',
    'FilesIsimOptional': 'PE-OPT-ISIM',
    'FilesIsimOptionalv2': 'PE-OPT-ISIM',
    'FilesEap': 'PE-EAP',
}

BASE = {None: 'TB_MF', 'MF': 'TB_MF', 'ADF.USIM': 'TB_USIM', 'ADF.ISIM': 'TB_ISIM', 'ADF.CSIM': 'TB_CSIM'}


class FileT:
    ARGS = ['fid', 'name', 'ftype', 'nb_rec', 'size', 'arr', 'sfi', 'default_val', 'content_rqd', 'params']

    def __init__(self, *args, **kw):
        d = dict(zip(self.ARGS, args))
        d.update(kw)
        self.fid = d.get('fid')
        self.name = d['name']
        self.ftype = d['ftype']
        self.nb_rec = d.get('nb_rec')
        self.size = d.get('size')
        self.arr = d.get('arr')
        self.sfi = d.get('sfi')
        self.default_val = d.get('default_val')
        self.content_rqd = bool(d.get('content_rqd'))
        self.repeat = bool(d.get('repeat', False))
        self.ppath = list(d.get('ppath', []) or [])
        self.pe_name = d.get('pe_name') or self.name.replace('.', '-').replace('_', '-').lower()
        self.range_end = None


class Evaluator:
    """Tiny, safe evaluator for the subset of Python used in templates.py"""

    def __init__(self, oids):
        self.oids = oids
        self.globals = {}
        self.classes = {}

    def expr(self, node, local):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            if node.id in local:
                return local[node.id]
            if node.id in self.globals:
                return self.globals[node.id]
            if node.id in self.classes:
                return self.classes[node.id]
            raise ValueError('unknown name %s' % node.id)
        if isinstance(node, ast.BinOp):
            a, b = self.expr(node.left, local), self.expr(node.right, local)
            if isinstance(node.op, ast.Add):
                return a + b
            if isinstance(node.op, ast.Sub):
                return a - b
            if isinstance(node.op, ast.Mult):
                return a * b
            raise ValueError('binop')
        if isinstance(node, (ast.List, ast.Tuple)):
            return [self.expr(e, local) for e in node.elts]
        if isinstance(node, ast.Set):
            return [self.expr(e, local) for e in node.elts]
        if isinstance(node, ast.Dict):
            return {self.expr(k, local): self.expr(v, local) for k, v in zip(node.keys, node.values)}
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == 'OID':
                return self.oids[node.attr]
            base = self.expr(node.value, local)
            if isinstance(base, dict):
                return base[node.attr]
            raise ValueError('attr')
        if isinstance(node, ast.Call):
            fn = node.func.id if isinstance(node.func, ast.Name) else None
            if fn == 'FileTemplate':
                args = [self.expr(a, local) for a in node.args]
                kw = {k.arg: self.expr(k.value, local) for k in node.keywords}
                return FileT(*args, **kw)
            if fn == 'deepcopy':
                return copy.deepcopy(self.expr(node.args[0], local))
            if fn == 'Path':
                return self.expr(node.args[0], local)
            if fn == 'range':
                return range(*[self.expr(a, local) for a in node.args])
            raise ValueError('call %s' % fn)
        raise ValueError('unsupported node %s' % ast.dump(node))

    def stmts(self, body, scope):
        for st in body:
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name):
                try:
                    scope[st.targets[0].id] = self.expr(st.value, scope)
                except ValueError as e:
                    if st.targets[0].id == 'files':
                        raise ValueError('%s: %s' % (scope.get('__name__'), e))
            elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                scope[st.target.id] = scope[st.target.id] + self.expr(st.value, scope)
            elif isinstance(st, ast.For):
                it = self.expr(st.iter, scope)
                for v in it:
                    scope[st.target.id] = v
                    self.stmts(st.body, scope)
                del scope[st.target.id]
            elif isinstance(st, ast.Expr) and isinstance(st.value, ast.Call):
                c = st.value
                if isinstance(c.func, ast.Attribute) and c.func.attr == 'append':
                    scope[c.func.value.id].append(self.expr(c.args[0], scope))
            elif isinstance(st, ast.ClassDef) and scope is self.globals:
                if not st.name.startswith('Files'):
                    continue
                cls = {'__name__': st.name, 'created_by_default': False, 'optional': False,
                       'extends': None, 'parent': None, 'base_path': None}
                # make the class namespace see module globals and earlier classes
                local = dict(cls)
                self.stmts(st.body, local)
                self.classes[st.name] = local
            # imports, docstrings etc. are ignored


def load_oids(path):
    tree = ast.parse(open(path).read())
    oids = {}
    for st in tree.body:
        if isinstance(st, ast.Assign) and isinstance(st.value, ast.Call) and \
                isinstance(st.value.func, ast.Name) and st.value.func.id == 'eOID':
            oids[st.targets[0].id] = '2.23.143.1.' + st.value.args[0].value
    return oids


def load_asn1_fields(path):
    txt = open(path).read()
    txt = re.sub(r'/\*.*?\*/', '', txt, flags=re.S)
    txt = re.sub(r'--[^\n]*', '', txt)
    out = {}
    for m in re.finditer(r'^(PE-[A-Za-z0-9-]+)\s*::=\s*SEQUENCE\s*\{(.*?)^\}', txt, flags=re.M | re.S):
        fields = []
        depth = 0
        for line in m.group(2).split('\n'):
            line = line.strip()
            if not line:
                continue
            if depth == 0:
                name = line.split()[0].rstrip(',')
                fields.append(name)
            depth += line.count('{') - line.count('}')
        out[m.group(1)] = fields
    return out


def oid_der(oid):
    parts = [int(x) for x in oid.split('.')]
    out = [40 * parts[0] + parts[1]]
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += enc
    return bytes(out)


# pySim's templates.py against the SAIP v3.0 template tables (section 9):
# transcription errors that give two files of one DF the same FID
FID_FIX = {
    ('EF.MMSSMODE', 0x4f21): 0x4f22,       # DF.MMSS: MLPL 4F20, MSPL 4F21, MMSSMODE 4F22
    ('EF.EXT7', 0x6fcb): 0x6fcc,           # CFIS 6FCB, EXT7 6FCC
    ('EF.MudMidCfgdata', 0x6ffd): 0x6ffe,  # USIM: EARFCNLIST 6FFD, MUDMIDCONFIGDATA 6FFE
    ('EF.MudMidCfgData', 0x6ffa): 0x6ffe,  # ISIM: WEBRTCURI 6FFA, MUDMIDCONFIGDATA 6FFE
}

# pySim names the ASN.1 fields of these files differently (PE-OPT-USIM)
FIELD_ALIAS = {
    'EF.IWL': 'ef-ial',
    'EF.EPDGIDEMSEL': 'ef-epdgselectionem',
    'EF.3GPPPSDOSLIST': 'ef-3gpppsdataoffservicelist',
}


def match_field(flist, pe_name):
    """Find the ASN.1 field for a template file; pySim's names occasionally
    differ in dashes/case or by a typo from the ASN.1 field names."""
    if pe_name in flist:
        return flist.index(pe_name)
    norm = lambda s: s.replace('-', '').lower()
    for i, f in enumerate(flist):
        if norm(f) == norm(pe_name):
            return i
    close = difflib.get_close_matches(norm(pe_name), [norm(f) for f in flist], n=1, cutoff=0.88)
    if close:
        return [norm(f) for f in flist].index(close[0])
    return None


def collapse_ranges(files):
    """Files listed once per FID of a range share one pe_name; keep the first,
    record the last FID of the range."""
    out = []
    by_name = {}
    for f in files:
        prev = by_name.get(f.pe_name)
        if prev is not None and f.fid is not None and prev.fid is not None and \
                f.ppath == prev.ppath and f.fid == (prev.range_end or prev.fid) + 1:
            prev.range_end = f.fid
            continue
        if prev is not None:
            # duplicate pe_name (e.g. EF.MSPL/EF.MMSSMODE share a FID) - keep first only
            continue
        by_name[f.pe_name] = f
        out.append(f)
    return out


# ---------------------------------------------------------------------------
# CSIM templates (SAIP v3.0 sections 9.7.1 / 9.7.2) - not part of pySim's
# templates.py, transcribed from the specification tables.
# (fid, name, type, nb_rec, size, arr, sfi, default, content_required)
CSIM_MANDATORY = [
    (None, 'ADF.CSIM', 'ADF', None, None, 14, None, None, False),
    (0x6f06, 'EF.ARR', 'LF', None, None, 10, 0x17, None, True),
    (0x6f21, 'EF.CALL_COUNT', 'CY', 10, 2, 7, None, '0000', False),
    (0x6f22, 'EF.IMSI_M', 'TR', None, 10, 6, 0x04, '00...00', False),
    (0x6f23, 'EF.IMSI_T', 'TR', None, 10, 6, 0x05, '00...00', False),
    (0x6f24, 'EF.TMSI', 'TR', None, 16, 13, 0x06, '000000000000000000FFFFFFFF000000', False),
    (0x6f25, 'EF.AH', 'TR', None, 2, 5, None, '0000', False),
    (0x6f26, 'EF.AOP', 'TR', None, 1, 5, None, None, True),
    (0x6f27, 'EF.ALOC', 'TR', None, 7, 5, None, None, True),
    (0x6f28, 'EF.CDMAHOME', 'LF', None, 5, 5, 0x0c, '00...00', False),
    (0x6f29, 'EF.ZNREGI', 'LF', None, 8, 5, None, '00...00', False),
    (0x6f2a, 'EF.SNREGI', 'TR', None, 7, 5, 0x0d, None, True),
    (0x6f2b, 'EF.DISTREGI', 'TR', None, 8, 5, None, '00...00', False),
    (0x6f2c, 'EF.ACCOLC', 'TR', None, 1, 2, 0x03, None, True),
    (0x6f2d, 'EF.TERM', 'TR', None, 1, 5, None, None, True),
    (0x6f2f, 'EF.ACP', 'TR', None, 7, 5, None, None, True),
    (0x6f30, 'EF.PRL', 'TR', None, None, 2, 0x07, None, True),
    (0x6f31, 'EF.RUIMID', 'TR', None, 5, 4, None, None, True),
    (0x6f32, 'EF.CSIM_ST', 'TR', None, 6, 2, 0x02, None, True),
    (0x6f33, 'EF.SPC', 'TR', None, 3, 3, None, '00...00', False),
    (0x6f34, 'EF.OTAPASPC', 'TR', None, 1, 5, None, '00', False),
    (0x6f35, 'EF.NAMLOCK', 'TR', None, 1, 5, None, None, True),
    (0x6f36, 'EF.OTA', 'TR', None, 17, 2, None, None, True),
    (0x6f37, 'EF.SP', 'TR', None, 1, 5, None, None, True),
    (0x6f38, 'EF.ESN_MEID_ME', 'TR', None, 8, 10, None, '00...00', False),
    (0x6f3a, 'EF.LI', 'TR', None, 6, 1, 0x0a, 'FF...FF', False),
    (0x6f42, 'EF.USGIND', 'TR', None, 1, 2, None, None, True),
    (0x6f43, 'EF.AD', 'TR', None, 3, 10, 0x01, '00...00', False),
    (0x6f45, 'EF.MAX_PRL', 'TR', None, 4, 2, None, None, True),
    (0x6f46, 'EF.SPCS', 'TR', None, 1, 12, None, None, True),
    (0x6f55, 'EF.MECRP', 'TR', None, 3, 5, None, '00...00', False),
    (0x6f70, 'EF.HOME_TAG', 'TR', None, None, 2, None, None, True),
    (0x6f71, 'EF.GROUP_TAG', 'TR', None, None, 2, None, None, True),
    (0x6f72, 'EF.SPECIFIC_TAG', 'TR', None, None, 2, None, None, True),
    (0x6f73, 'EF.CALL_PROMPT', 'TR', None, None, 2, None, None, True),
]
CSIM_OPTIONAL = [
    (0x6f2e, 'EF.SSCI', 'TR', None, 1, 5, None, None, True),
    (0x6f3b, 'EF.FDN', 'LF', 20, 26, 8, None, 'FF...FF', False),
    (0x6f3c, 'EF.SMS', 'LF', None, None, 5, None, '00FF...FF', False),
    (0x6f3d, 'EF.SMSP', 'LF', None, None, 5, None, 'FF...FF', False),
    (0x6f3e, 'EF.SMSS', 'TR', None, None, 5, None, 'FF...FF', False),
    (0x6f3f, 'EF.SSFC', 'TR', None, None, 5, None, None, True),
    (0x6f41, 'EF.SPN', 'TR', None, 35, 10, 0x08, None, True),
    (0x6f44, 'EF.MDN', 'LF', None, 11, 5, None, None, True),
    (0x6f47, 'EF.ECC', 'TR', None, None, 10, 0x09, 'FF...FF', False),
    (0x6f48, 'EF.ME3GPDOPC', 'TR', None, 1, 5, None, '00', False),
    (0x6f49, 'EF.3GPDOPM', 'TR', None, 1, 5, None, None, True),
    (0x6f4a, 'EF.SIPCAP', 'TR', None, 4, 2, None, None, True),
    (0x6f4b, 'EF.MIPCAP', 'TR', None, 5, 2, None, None, True),
    (0x6f4c, 'EF.SIPUPP', 'TR', None, None, 2, None, None, True),
    (0x6f4d, 'EF.MIPUPP', 'TR', None, None, 2, None, None, True),
    (0x6f4e, 'EF.SIPSP', 'TR', None, 1, 5, None, None, True),
    (0x6f4f, 'EF.MIPSP', 'TR', None, 1, 5, None, None, True),
    (0x6f50, 'EF.SIPPAPSS', 'TR', None, None, 5, None, None, True),
    (0x6f53, 'EF.PUZL', 'TR', None, None, 2, None, None, True),
    (0x6f54, 'EF.MAXPUZL', 'TR', None, 5, 2, None, None, True),
    (0x6f56, 'EF.HRPDCAP', 'TR', None, 3, 2, None, None, True),
    (0x6f57, 'EF.HRPDUPP', 'TR', None, None, 2, None, None, True),
    (0x6f58, 'EF.CSSPR', 'TR', None, 1, 2, None, 'FF', False),
    (0x6f59, 'EF.ATC', 'TR', None, 1, 2, None, None, True),
    (0x6f5a, 'EF.EPRL', 'TR', None, None, 2, 0x0e, None, True),
    (0x6f5b, 'EF.BCSMScfg', 'TR', None, 1, 2, None, None, True),
    (0x6f5c, 'EF.BCSMSpref', 'TR', None, 1, 5, None, 'FF', False),
    (0x6f5d, 'EF.BCSMStable', 'LF', None, None, 2, None, '00FF...FF', False),
    (0x6f5e, 'EF.BCSMSp', 'LF', None, 2, 5, None, 'FFFF', False),
    (0x6f63, 'EF.BAKPARA', 'LF', None, None, 2, None, None, True),
    (0x6f64, 'EF.UpBAKPARA', 'CY', None, None, 2, None, None, True),
    (0x6f65, 'EF.MMSN', 'LF', None, None, 5, None, '000000FF...FF', False),
    (0x6f66, 'EF.EXT8', 'LF', None, None, 5, None, 'FF...FF', False),
    (0x6f67, 'EF.MMSICP', 'TR', None, None, 2, None, 'FF...FF', False),
    (0x6f68, 'EF.MMSUP', 'LF', None, None, 5, None, 'FF...FF', False),
    (0x6f69, 'EF.MMSUCP', 'TR', None, None, 5, None, 'FF...FF', False),
    (0x6f6a, 'EF.AUTH_CAPABILITY', 'LF', None, 5, 2, None, '00...00', False),
    (0x6f6b, 'EF.3GCIK', 'TR', None, 32, 2, 0x0b, None, True),
    (0x6f6c, 'EF.DCK', 'TR', None, 20, 5, None, None, True),
    (0x6f6d, 'EF.GID1', 'TR', None, None, 2, None, None, True),
    (0x6f6e, 'EF.GID2', 'TR', None, None, 2, None, None, True),
    (0x6f6f, 'EF.CDMACNL', 'TR', None, None, 2, None, None, True),
    (0x6f74, 'EF.SF_EUIMID', 'TR', None, 7, 4, None, None, True),
    (0x6f75, 'EF.EST', 'TR', None, None, 8, 0x0f, None, True),
    (0x6f76, 'EF.HIDDEN_KEY', 'TR', None, 4, 5, None, None, True),
    (0x6f77, 'EF.LCSVER', 'TR', None, None, 2, None, None, True),
    (0x6f78, 'EF.LCSCP', 'TR', None, None, 2, None, None, True),
    (0x6f79, 'EF.SDN', 'LF', None, None, 2, None, None, True),
    (0x6f7a, 'EF.EXT2', 'LF', None, 13, 8, None, None, True),
    (0x6f7b, 'EF.EXT3', 'LF', None, 13, 2, None, None, True),
    (0x6f7c, 'EF.ICI', 'CY', None, None, 5, 0x10, None, True),
    (0x6f7d, 'EF.OCI', 'CY', None, None, 5, 0x11, None, True),
    (0x6f7e, 'EF.EXT5', 'LF', None, 13, 5, None, None, True),
    (0x6f7f, 'EF.CCP2', 'LF', None, None, 5, 0x12, None, True),
    (0x6f80, 'EF.AppLabels', 'TR', None, None, 2, None, None, True),
    (0x6f81, 'EF.MODEL', 'TR', None, 126, 5, None, 'FF...FF', False),
    (0x6f82, 'EF.RC', 'TR', None, None, 10, None, None, True),
    (0x6f83, 'EF.SMSCAP', 'TR', None, 4, 2, None, None, True),
    (0x6f84, 'EF.MIPFlags', 'TR', None, 1, 2, None, None, True),
    (0x6f85, 'EF.3GPDUPPExt', 'TR', None, None, 2, None, None, True),
    (0x6f87, 'EF.IPV6CAP', 'TR', None, 21, 2, None, None, True),
    (0x6f88, 'EF.TCPConfig', 'TR', None, 2, 2, None, None, True),
    (0x6f89, 'EF.DGC', 'TR', None, 3, 2, None, None, True),
    (0x6f8a, 'EF.WAPBrowserCP', 'TR', None, None, 2, None, None, True),
    (0x6f8b, 'EF.WAPBrowserBM', 'TR', None, None, 5, None, None, True),
    (0x6f8c, 'EF.MMSConfig', 'TR', None, 8, 2, None, None, True),
    (0x6f8d, 'EF.JDL', 'TR', None, None, 2, None, None, True),
]


def add_csim_templates(classes):
    mk = lambda rows: [FileT(*r) for r in rows]
    for name, oid, rows, cbd, opt, base in (
            ('FilesCsimMandatory', '2.23.143.1.2.10', CSIM_MANDATORY, True, False, None),
            ('FilesCsimMandatoryV2', '2.23.143.1.2.10.2', CSIM_MANDATORY, True, False, None),
            ('FilesCsimOptional', '2.23.143.1.2.11', CSIM_OPTIONAL, False, True, 'ADF.CSIM'),
            ('FilesCsimOptionalV2', '2.23.143.1.2.11.2', CSIM_OPTIONAL, False, True, 'ADF.CSIM')):
        if name not in classes:
            classes[name] = {'__name__': name, 'files': mk(rows), 'oid': oid, 'created_by_default': cbd,
                             'optional': opt, 'base_path': base, 'extends': None, 'parent': None}
            PE_TYPE[name] = 'PE-CSIM' if not opt else 'PE-OPT-CSIM'


RUST_FT = {'MF': 'FileType::Mf', 'DF': 'FileType::Df', 'ADF': 'FileType::Adf', 'TR': 'FileType::Transparent',
           'LF': 'FileType::LinearFixed', 'CY': 'FileType::Cyclic', 'BT': 'FileType::BerTlv'}
RUST_BASE = {'TB_MF': 'TemplateBase::Mf', 'TB_USIM': 'TemplateBase::Usim', 'TB_ISIM': 'TemplateBase::Isim',
             'TB_CSIM': 'TemplateBase::Csim'}

RUST_HEAD = '''//! SAIP file templates (SAIP section 9).
//!
//! GENERATED by tools/gen_saip_templates.py from pySim templates.py and %s.
//! Do not edit.

use crate::uicc::fs::FileType;

/// Where the base DF of a template is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TemplateBase {
    Mf,
    /// the last ADF.USIM created
    Usim,
    /// the last ADF.ISIM created
    Isim,
    /// the last ADF.CSIM created
    Csim,
}

/// A file of a template.
#[derive(Clone, Copy, Debug)]
pub(crate) struct TemplateFile {
    /// 0 for ADFs (the PE gives a temporary FID)
    pub(crate) fid: u16,
    /// the last FID if the template covers a range of FIDs
    pub(crate) range_end: Option<u16>,
    /// the intermediate DFs below the template's base DF
    pub(crate) parent_path: &'static [u16],
    /// the number of records (record EFs), 0: given by the PE
    pub(crate) record_count: u16,
    pub(crate) typ: FileType,
    /// the file size (transparent, BER-TLV) or record length (record EFs), 0: given by the PE
    pub(crate) size: u16,
    /// the record number in EF.ARR
    pub(crate) arr: u8,
    /// the short file identifier, 0: none
    pub(crate) sfi: u8,
    /// the context tag number of this file in the PE
    pub(crate) tag_number: u8,
    pub(crate) content_required: bool,
    /// the default value is a pattern repeated over the file
    pub(crate) repeat: bool,
    /// the default content pattern, e.g. "FF...FF"; none: 'FF' bytes
    pub(crate) default_value: Option<&'static str>,
}

/// A template: the files of a PE (SAIP 9).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Template {
    pub(crate) name: &'static str,
    pub(crate) oid: &'static [u8],
    pub(crate) files: &'static [TemplateFile],
    pub(crate) created_by_default: bool,
    /// the files are added to an existing base DF
    pub(crate) optional: bool,
    pub(crate) base: TemplateBase,
}

#[allow(clippy::too_many_arguments)]
const fn f(fid: u16, range_end: Option<u16>, parent_path: &'static [u16], record_count: u16, typ: FileType, size: u16, arr: u8,
           sfi: u8, tag_number: u8, content_required: bool, repeat: bool, default_value: Option<&'static str>) -> TemplateFile {
    TemplateFile { fid, range_end, parent_path, record_count, typ, size, arr, sfi, tag_number, content_required, repeat, default_value }
}
'''


def rust_ident(name):
    return re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', name).upper()


def rust_module(asn, rs):
    out = [RUST_HEAD % asn]
    for name, oid, rows, cbd, opt, base in rs:
        out.append('\n#[rustfmt::skip]\nstatic TF_%s: [TemplateFile; %d] = [\n%s];\n' % (rust_ident(name), len(rows), ''.join(rows)))
    out.append('\n/// The templates.\n#[rustfmt::skip]\npub(crate) static TEMPLATES: [Template; %d] = [\n' % len(rs))
    for name, oid, rows, cbd, opt, base in rs:
        out.append('    Template { name: "%s", oid: &[%s], files: &TF_%s, created_by_default: %s, optional: %s, base: %s },\n' % (
            name, ', '.join('0x%02x' % b for b in oid), rust_ident(name), 'true' if cbd else 'false',
            'true' if opt else 'false', RUST_BASE[base]))
    out.append('];\n')
    return ''.join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--pysim', required=True, help='path to a pySim checkout')
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap.add_argument('--rust', action='store_true', help=argparse.SUPPRESS)  # the only output; kept for old command lines
    ap.add_argument('--out', default=os.path.join(root, 'crates', 'euicc', 'src', 'saip', 'templates.rs'),
                    help='output file (default: crates/euicc/src/saip/templates.rs)')
    args = ap.parse_args()

    sd = os.path.join(args.pysim, 'pySim', 'esim', 'saip')
    asn_dir = os.path.join(args.pysim, 'pySim', 'esim', 'asn1', 'saip')
    asn = [f for f in os.listdir(asn_dir) if f.startswith('PE_Definitions')][0]
    oids = load_oids(os.path.join(sd, 'oid.py'))
    fields = load_asn1_fields(os.path.join(asn_dir, asn))
    ev = Evaluator(oids)
    ev.stmts(ast.parse(open(os.path.join(sd, 'templates.py')).read()).body, ev.globals)
    add_csim_templates(ev.classes)

    order = [n for n in PE_TYPE if n in ev.classes]
    warnings = []
    rs = []    # (name, oid, rows, created_by_default, optional, base)
    for name in order:
        cls = ev.classes[name]
        pe = PE_TYPE[name]
        flist = fields[pe]
        files = collapse_ranges(cls['files'])
        rows = []
        for f in files:
            fid = FID_FIX.get((f.name, f.fid), f.fid)
            if f.ftype == 'DF' and fid is not None and (fid & 0xFF00) == 0x6F00:
                warnings.append('%s %s: DF with EF-style FID %04X, using %04X' % (name, f.name, fid, 0x5F00 | (fid & 0xFF)))
                fid = 0x5F00 | (fid & 0xFF)
            idx = match_field(flist, FIELD_ALIAS.get(f.name, f.pe_name))
            if idx is None:
                # a file the interpreter could never find in its PE: not a table to ship
                sys.exit('%s: %s (%s) not found in %s: add it to FIELD_ALIAS' % (name, f.name, f.pe_name, pe))
            pp = (f.ppath + [0, 0])[:2]
            size = f.size or 0
            if not f.arr:
                sys.exit('%s: %s without an EF.ARR record' % (name, f.name))
            rows.append('    f(0x%04x, %s, &[%s], %d, %s, %d, %d, %d, %d, %s, %s, %s), // %s\n' % (
                fid or 0, 'Some(0x%04x)' % f.range_end if f.range_end else 'None',
                ', '.join('0x%04x' % x for x in pp if x), f.nb_rec or 0, RUST_FT[f.ftype], size, f.arr,
                f.sfi or 0, idx, 'true' if f.content_rqd else 'false', 'true' if f.repeat else 'false',
                'None' if not f.default_val else 'Some("%s")' % f.default_val, f.name))
        oid = oid_der(cls['oid'])
        base = cls.get('base_path')
        if isinstance(base, str):
            base = base.split('/')[-1]
        rs.append((name, oid, rows, bool(cls.get('created_by_default')), bool(cls.get('optional')),
                   BASE.get(base, 'TB_MF')))
    with open(args.out, 'w') as fh:
        fh.write(rust_module(asn, rs))
    for w in warnings:
        print('warning:', w, file=sys.stderr)
    print('wrote %s (%d templates)' % (args.out, len(order)))


if __name__ == '__main__':
    main()
