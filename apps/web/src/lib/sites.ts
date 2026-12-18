/* Official logos, read from each organization's own website (its declared <link rel="icon">
   or apple-touch-icon) and checked to display from another site. Only first-party assets.
   NVD and CVE.org forbid cross-site display of their icons, so they use a monogram. */

export type Site={key:string,name:string,short:string,org?:RegExp,hosts:RegExp,icons:string[],mono?:string}

export const SITES:Site[]=[
  {key:'cisa',name:'Cybersecurity and Infrastructure Security Agency',short:'CISA',
    org:/\bCISA\b|Cybersecurity and Infrastructure Security Agency/i,hosts:/(^|\.)cisa\.gov$/,
    icons:['https://www.cisa.gov/profiles/cisad8_gov/themes/custom/gesso/favicon.png']},
  {key:'fbi',name:'Federal Bureau of Investigation',short:'FBI',org:/Federal Bureau of Investigation|\bFBI\b/,hosts:/(^|\.)fbi\.gov$/,
    icons:['https://www.fbi.gov/favicon.ico']},
  {key:'doe',name:'U.S. Department of Energy',short:'U.S. DOE',org:/Department of Energy/i,hosts:/(^|\.)energy\.gov$/,
    icons:['https://www.energy.gov/apple-touch-icon.png']},
  {key:'nvd',name:'National Vulnerability Database',short:'NVD',org:/National Vulnerability Database|\bNVD\b/,hosts:/(^|\.)nvd\.nist\.gov$/,
    icons:[],mono:'NVD'},
  {key:'cve',name:'CVE Program',short:'CVE',org:/CVE Program/i,hosts:/(^|\.)cve\.org$/,icons:[],mono:'CVE'},
  {key:'first',name:'FIRST',short:'FIRST',org:/\bFIRST\b/,hosts:/(^|\.)first\.org$/,icons:['https://www.first.org/favicon.ico']},
  {key:'cccs',name:'Canadian Centre for Cyber Security',short:'Cyber Centre (Canada)',org:/Canadian Centre for Cyber Security/i,hosts:/(^|\.)cyber\.gc\.ca$/,
    icons:['https://www.cyber.gc.ca/GCWeb/assets/favicon-mobile.png']},
  {key:'certeu',name:'CERT-EU',short:'CERT-EU',org:/CERT-EU/i,hosts:/(^|\.)cert\.europa\.eu$/,icons:['https://cert.europa.eu/favicon.ico']},
  {key:'certin',name:'Indian Computer Emergency Response Team',short:'CERT-In',org:/CERT-In|Indian Computer Emergency Response Team/i,hosts:/(^|\.)cert-in\.org\.in$/,
    icons:['https://www.cert-in.org.in/favicon.ico']},
  {key:'ncsc',name:'UK National Cyber Security Centre',short:'NCSC (UK)',org:/National Cyber Security Centre/i,hosts:/(^|\.)ncsc\.gov\.uk$/,
    icons:['https://www.ncsc.gov.uk/themes/custom/ennerdale/favicons/favicon-32x32.png']},
  {key:'nao',name:'UK National Audit Office',short:'National Audit Office',org:/National Audit Office/i,hosts:/(^|\.)nao\.org\.uk$/,
    icons:['https://www.nao.org.uk/wp-content/themes/nao-theme/static/img/apple-touch-icon.png']},
  {key:'govuk',name:'GOV.UK',short:'UK Government',org:/Foreign Office|GOV\.UK/i,hosts:/(^|\.)gov\.uk$/,icons:['https://www.gov.uk/favicon.ico']},
  {key:'mitre',name:'MITRE ATT&CK',short:'MITRE ATT&CK',org:/MITRE/i,hosts:/(^|\.)mitre\.org$/,icons:['https://attack.mitre.org/theme/favicon.ico']},
  {key:'greynoise',name:'GreyNoise',short:'GreyNoise',org:/GreyNoise/i,hosts:/(^|\.)greynoise\.io$/,
    icons:['https://cdn.prod.website-files.com/625f93b2923b4f2b1f2e7b64/625f93b2923b4f7fb02e7c32_gn_favicon_256.png']},
  {key:'talos',name:'Cisco Talos',short:'Cisco Talos',org:/Talos/i,hosts:/(^|\.)talosintelligence\.com$/,
    icons:['https://blog.talosintelligence.com/favicon.ico']},
  {key:'github',name:'GitHub',short:'GitHub',org:/on GitHub|^GitHub/i,hosts:/(^|\.)github\.com$/,icons:['https://github.com/apple-touch-icon.png']},
  {key:'php',name:'PHP project',short:'PHP',org:/^PHP project$/i,hosts:/(^|\.)php\.net$/,icons:['https://www.php.net/favicon.ico']},
  {key:'cncf',name:'CNCF',short:'CNCF',org:/CNCF/i,hosts:/(^|\.)cncf\.io$/,icons:['https://www.cncf.io/apple-touch-icon.png']},
  {key:'msrc',name:'Microsoft Security Response Center',short:'MSRC',org:/Security Response Center|\bMSRC\b/i,hosts:/^msrc\.microsoft\.com$/,
    icons:['https://msrc.microsoft.com/apple-touch-icon.png']},
  {key:'microsoft',name:'Microsoft',short:'Microsoft',org:/^Microsoft/i,hosts:/(^|\.)microsoft\.com$/,icons:['https://www.microsoft.com/favicon.ico']},
  {key:'thn',name:'The Hacker News',short:'The Hacker News',org:/Hacker News/i,hosts:/(^|\.)thehackernews\.com$/,
    icons:['https://blogger.googleusercontent.com/img/b/R29vZ2xl/AVvXsEgQQyjwPYjJP0wddSEB8Dlpr3dlnQUs52-WmlrZfqJoBPeOvv2Zoqlq-FhEAz_Xeprj_mtrI1MGCW1JS840JUjVEK6VoNe6zCNNTw_7YmyvNmf3E5pprZ3zqP8lszq74Wt97SvbJo5yeuyep0U6-nGs0vdarg4_WUrc5r6L0ML0xE-BsPipJd2-1PMHTvO1/s196-e365/thn.jpg',
      'https://thehackernews.com/favicon.ico']},
  {key:'bleeping',name:'BleepingComputer',short:'BleepingComputer',org:/BleepingComputer/i,hosts:/(^|\.)bleepingcomputer\.com$/,
    icons:['https://www.bleepingcomputer.com/apple-touch-icon.png']},
  {key:'krebs',name:'Krebs on Security',short:'Krebs on Security',org:/Krebs/i,hosts:/(^|\.)krebsonsecurity\.com$/,icons:['https://krebsonsecurity.com/favicon.ico']},
  {key:'google',name:'Google Security Blog',short:'Google Security',org:/Google/i,hosts:/^security\.googleblog\.com$/,icons:['https://security.googleblog.com/favicon.ico']},
]

function hostOf(url:string|null|undefined){
  if(!url)return null
  try{return new URL(url).hostname.toLowerCase()}catch{return null}
}

/* The organization comes first: a CISA bulletin hosted on a mailing-list domain is still CISA's. */
export function siteFor(org?:string|null,url?:string|null):Site|null{
  if(org){const byOrg=SITES.find(site=>site.org?.test(org));if(byOrg)return byOrg}
  const host=hostOf(url)
  return host?SITES.find(site=>site.hosts.test(host))??null:null
}
