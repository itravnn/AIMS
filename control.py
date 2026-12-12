import csv
import re,json,argparse,ipaddress
from pathlib import Path
RULES={
'EMAIL':r'\b[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}\b',
'PHONE':r'(?<!\d)(?:\+84|0)[35789]\d{8}(?!\d)',
'CCCD':r'(?<!\d)\d{12}(?!\d)',
'IP_ADDRESS':r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
'INTERNAL_URL':r'https?://[^\s,;]+',
}
CONTEXT={ 'PERSON':r'họ tên|khách hàng|tên nhân viên', 'ADDRESS':r'địa chỉ', 'BANK_ACCOUNT':r'số tài khoản|STK', 'CARD_NUMBER':r'số thẻ', 'FINANCIAL_AMOUNT':r'dư nợ|số dư', 'PASSWORD':r'mật khẩu|password', 'USERNAME':r'tài khoản đăng nhập|username|tài khoản kết nối', 'API_KEY':r'api[ _-]?key', 'SECRET_KEY':r'secret[ _-]?key', 'TOKEN':r'access[ _-]?token|token', 'HOSTNAME':r'hostname|tên máy chủ', 'DATABASE':r'tên cơ sở dữ liệu|database name', 'EMPLOYEE_ID':r'mã nhân viên', 'SALARY':r'mức lương|lương', 'BUSINESS_SECRET':r'quy tắc nội bộ|chính sách mật', 'CONFIDENTIAL_PROJECT':r'dự án mật'}
from urllib.parse import urlsplit
EXTRA = {
    'BUSINESS_SECRET': r'(?i:chính sách chưa công bố cho phép)\s+([^;\n]+?)(?=\s+nhưng|;|$)',
    'PHONE_CONTEXT': r'(?i:SĐT|số điện thoại|báo số)\s*:?\s*((?:\d[ .-]?){9,10}\d)(?!\d)',
    'PHONE': r'(?<!\d)(?:\+84|0)[35789](?:[ .-]?\d){8}(?!\d)',
    'PERSON': r'(?:(?i:khách hàng|anh|chị|họ tên|tên nhân viên)\s*:?\s+)([A-ZÀ-Ỹ][a-zà-ỹ]+(?: [A-ZÀ-Ỹ][a-zà-ỹ]+){1,4})',
    'TOKEN': r'(?i:authorization\s*:\s*bearer)\s+([\w.~/+=-]+)',
    'CARD_NUMBER': r'(?i:(?:số )?thẻ)\s*:?\s*((?:\d[ -]?){12,18}\d)(?!\d)',
    'DATABASE': r'(?i:schema|database(?: name)?|tên cơ sở dữ liệu)\s*[:=]?\s*([\w]+)',
    'USERNAME': r'(?i:tài khoản)\s+([\w]+_[\w]+)',
}
INTERNAL_SUFFIXES = ('.internal', '.internal.example', '.local', '.corp')
# Expanded contextual rules; annotations are used only for evaluation.
EXTRA.update({
    'SALARY': r'(?i:(?:lương của nhân viên là|nhân viên nhận)\s+)(\d+(?:[.,]\d+)?\s*(?:triệu|nghìn|tỷ)\s*đồng)',
    'HOSTNAME': r'(?i:máy chủ)\s+([a-zA-Z0-9]+(?:[.-][a-zA-Z0-9]+)+)',
    'EMPLOYEE_ID': r'(?i:mã nhân viên)\s+([a-zA-Z0-9]+(?:[-_][a-zA-Z0-9]+)+)',
})
PUBLIC_HOSTS = {'example.com', 'www.example.com'}
def detect(s, dictionary):
    found=[]
    def add(a,b,k):
        if a<b and not re.search(r'\[[A-Z_]+\]',s[a:b]): found.append((a,b,k))
    for kind,pat in EXTRA.items():
        for m in re.finditer(pat,s):
            a,b=m.span(1 if m.lastindex else 0); add(a,b,'PHONE' if kind=='PHONE_CONTEXT' else kind)
    for kind,labels in CONTEXT.items():
        for m in re.finditer(r'(?i)(?:'+labels+r')\s*(?::|=|là)\s*([^;\n]+?)(?=;|\n|$)',s):
            a,b=m.span(1); val=s[a:b]
            if kind=='PERSON': continue
            if kind in {'PASSWORD','USERNAME','API_KEY','SECRET_KEY','TOKEN','HOSTNAME','DATABASE','EMPLOYEE_ID','BANK_ACCOUNT','CARD_NUMBER'}:
                val=re.split(r'[,;\s]+',val)[0] if kind!='CARD_NUMBER' else val
            val=val.rstrip(' .,!'); add(a,a+len(val),kind)
    for kind,pat in RULES.items():
        for m in re.finditer(pat,s):
            a,b=m.span()
            if kind=='IP_ADDRESS':
                try: ipaddress.ip_address(m.group())
                except ValueError: continue
            if kind=='CCCD' and re.search(r'(?i)(?:mã (?:ticket|yêu cầu)|STK|số tài khoản)\s*[:=]?\s*$',s[:a]): continue
            if kind=='INTERNAL_URL':
                b=a+len(m.group().rstrip('.,!')); host=urlsplit(s[a:b]).hostname or ''
                if host.lower() in PUBLIC_HOSTS: continue
                # Unknown domains are conservatively masked as well.
            add(a,b,kind)
    for kind,terms in dictionary.items():
        for term in terms:
            if term:
                for m in re.finditer(re.escape(term),s,re.I): add(*m.span(),kind)
    merged=[]
    for a,b,k in sorted(found,key=lambda x:(x[0],-x[1])):
        if merged and a<merged[-1][1]:
            x,y,t=merged[-1]; merged[-1]=(x,max(y,b),t)
        else: merged.append((a,b,k))
    return merged

def mask(s,d):
    spans=detect(s,d); out=s
    for a,b,k in reversed(spans): out=out[:a]+'['+k+']'+out[b:]
    return out,spans

def run(tickets,d):
    output=[]; tp=fp=fn=covered=total=0; blocked=0
    for ticket in tickets:
        result={}; residual=False
        for field in ('title','description'):
            s=ticket[field]; masked,spans=mask(s,d); result[field]=masked
            # Remove generated placeholders before scanning again.
            residual |= bool(detect(masked,d))
            if 'annotations' in ticket:
                gold={(x['start'],x['end'],x['type']) for x in ticket['annotations'] if x['field']==field}; pred=set(spans)
                tp+=len(gold&pred); fp+=len(pred-gold); fn+=len(gold-pred); total+=len(gold)
                covered+=sum(any(a<=x and b>=y for a,b,k in spans) for x,y,t in gold)
        blocked+=int(residual)
        output.append({'status':'BLOCK' if residual else 'REVIEW_REQUIRED','payload':None if residual else result})
    div=lambda a,b: a/b if b else None
    p=div(tp,tp+fp); r=div(tp,tp+fn)
    return output,{'tickets':len(tickets),'blocked':blocked,'annotated_entities':total,'exact_tp':tp,'exact_fp':fp,'exact_fn':fn,'precision':p,'recall':r,'f1':div(2*p*r,p+r) if p is not None and r is not None else None,'masking_coverage':div(covered,total),'note':'REVIEW_REQUIRED is not authorization to transmit. Metrics use annotated tickets only.'}
def export_masked(tickets, output, filename='ticket_500_sau_xu_ly.csv'):
    def safe_cell(value):
        value = str(value or '')
        return "'" + value if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')) else value
    with open(filename, 'w', encoding='utf-8-sig', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['Mã ticket', 'Tiêu đề', 'Nội dung', 'Trạng thái'])
        for ticket, result in zip(tickets, output):
            payload = result['payload'] or {}
            writer.writerow([safe_cell(v) for v in (ticket['ticket_id'], payload.get('title'), payload.get('description'), result['status'])])

def load_csv(filename):
    tickets = []
    with open(filename, encoding='utf-8-sig', newline='') as f:
        for row in csv.DictReader(f):
            ticket = {'ticket_id': row['Mã ticket'], 'title': row['Tiêu đề'],
                      'description': row['Nội dung'], 'annotations': []}
            kinds = row['Loại thông tin nhạy cảm'].strip()
            values = row['Giá trị gán nhãn'].strip()
            if kinds or values:
                types = [x.strip() for x in kinds.split(';')]
                vals = [x.strip() for x in values.split(';')] if len(types)>1 else [values]
                if len(types) != len(vals):
                    raise ValueError(f"Invalid labels: {ticket['ticket_id']}")
                for kind, value in zip(types, vals):
                    matches = [(field, m.start(), m.end()) for field in ('title', 'description')
                               for m in re.finditer(re.escape(value), ticket[field])] if value else []
                    if len(matches) != 1:
                        raise ValueError(f"Missing or ambiguous annotation: {ticket['ticket_id']} {kind}")
                    field, start, end = matches[0]
                    ticket['annotations'].append(dict(field=field, start=start, end=end, type=kind))
            tickets.append(ticket)
    return tickets

if __name__=='__main__':
    p=argparse.ArgumentParser(); p.add_argument('--input',default='ticket_mau_500.csv'); p.add_argument('--dictionary',default='dictionary.json'); a=p.parse_args()
    tickets=load_csv(a.input)
    output,report=run(tickets,json.loads(Path(a.dictionary).read_text(encoding='utf-8')))
    export_masked(tickets,output)
    print(json.dumps(report,ensure_ascii=False,indent=2))
