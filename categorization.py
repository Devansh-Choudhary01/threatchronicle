"""Conservative, source-field-backed archive categories."""

import re
from functools import lru_cache
from itertools import groupby

VULNERABILITY_CATEGORIES = (
    'Web Applications',
    'Operating Systems',
    'Network Security',
    'Cloud Security',
    'Mobile Security',
    'IoT and Hardware',
    'Database Security',
    'Software Dependencies',
    'AI Security',
    'Documented Zero-Days',
)

INCIDENT_CATEGORIES = (
    'Ransomware',
    'Data Breaches',
    'Malware',
    'Supply Chain',
    'Web Attacks',
    'DDoS',
    'Cyber Espionage',
    'Phishing',
    'Critical Infrastructure',
    'Cloud Attacks',
    'Financial Cybercrime',
    'India-related incidents',
)

_PRODUCT_TERMS = {
    'Operating Systems': (
        'windows', 'linux_kernel', 'ubuntu_linux', 'debian_linux',
        'red_hat_enterprise_linux', 'mac_os', 'freebsd', 'openbsd',
        'netbsd', 'sunos', 'fedora', 'suse_linux',
    ),
    'Network Security': (
        'router', 'firewall', 'vpn', 'switch', 'fortios', 'junos',
        'pan-os', 'cisco_asa', 'ios_xe', 'ios_xr', 'dns_server',
        'wireless_controller',
    ),
    'Cloud Security': (
        'amazon_web_services', 'aws_', 'azure', 'google_cloud',
        'alibaba_cloud', 'oracle_cloud', 'cloudflare', 'openstack',
        'cloud_foundry',
    ),
    'Mobile Security': (
        'android', 'ios_', 'iphone', 'ipad', 'mobile_device',
        'mobile_application', 'samsung_mobile',
    ),
    'IoT and Hardware': (
        'firmware', 'bios', 'uefi', 'ipmi', 'baseboard_management',
        'industrial_control', 'plc_', 'scada', 'camera_firmware',
        'smart_home', 'embedded_device',
    ),
    'Database Security': (
        'mysql', 'postgresql', 'mongodb', 'mariadb', 'oracle_database',
        'redis', 'sqlite', 'cassandra', 'sql_server', 'elasticsearch',
        'db2_', 'clickhouse',
    ),
    'Software Dependencies': (
        'log4j', 'openssl', 'curl', 'apache_commons', 'jquery', 'lodash',
        'spring_framework', 'react', 'angular', 'vue.js', 'node.js',
        'glibc', 'libpng', 'zlib', 'requests', 'django', 'flask',
        'symfony', 'wordpress', 'drupal',
    ),
    'AI Security': (
        'tensorflow', 'pytorch', 'huggingface', 'transformers', 'mlflow',
        'langchain', 'llama', 'machine_learning', 'artificial_intelligence',
    ),
}

_WEB_CWES = ('CWE-79', 'CWE-89', 'CWE-352', 'CWE-22', 'CWE-78', 'CWE-918', 'CWE-601', 'CWE-611')
_WEB_PRODUCTS = (
    'apache_http_server', 'nginx', 'tomcat', 'http_server', 'web_server',
    'wordpress', 'drupal', 'joomla', 'php', 'rails', 'django',
    'spring_framework', 'web_application',
)

_INCIDENT_CATEGORY_VALUES = {
    'Ransomware': ('ransomware',),
    'Data Breaches': ('data breach', 'data theft', 'data leak', 'data exfiltration'),
    'Malware': ('malware', 'malware campaign'),
    'Supply Chain': ('supply chain', 'supply-chain compromise', 'software supply chain'),
    'Web Attacks': ('web attack', 'web application attack', 'php-cgi exploitation'),
    'DDoS': ('ddos', 'denial of service'),
    'Cyber Espionage': ('cyber espionage', 'espionage'),
    'Phishing': ('phishing', 'credential phishing'),
    'Critical Infrastructure': ('critical infrastructure',),
    'Cloud Attacks': ('cloud attack', 'cloud compromise'),
    'Financial Cybercrime': ('financial cybercrime', 'banking fraud', 'financial fraud'),
}


def _product_clause(terms, alias='c'):
    predicates = []
    arguments = []
    for term in terms:
        pattern = '%' + term.lower() + '%'
        predicates.append('(lower(p.vendor) LIKE ? OR lower(p.product) LIKE ?)')
        arguments.extend((pattern, pattern))
    return (
        f"EXISTS (SELECT 1 FROM cve_products p WHERE p.id={alias}.id AND ("
        + ' OR '.join(predicates) + '))',
        arguments,
    )


def vulnerability_condition(category, alias='c'):
    if category not in VULNERABILITY_CATEGORIES:
        raise ValueError('Unknown vulnerability category')
    if category == 'Documented Zero-Days':
        return (
            f"""((
                lower({alias}.description) LIKE '%zero-day%'
                OR lower({alias}.description) LIKE '%zero day%'
                OR lower({alias}.description) LIKE '%0-day%'
            ) AND EXISTS (SELECT 1 FROM kev z WHERE z.id={alias}.id))""",
            [],
        )
    product_terms = _WEB_PRODUCTS if category == 'Web Applications' else _PRODUCT_TERMS.get(category, ())
    product_sql, product_args = _product_clause(product_terms, alias)
    if category != 'Web Applications':
        return product_sql, product_args
    cwe_sql, cwe_args = _web_cwe_condition(alias)
    return (
        f"({product_sql} OR ({cwe_sql}))",
        product_args + cwe_args,
    )


def _web_cwe_condition(alias):
    placeholders = ','.join('?' for _ in _WEB_CWES)
    return (f"EXISTS (SELECT 1 FROM cve_cwes w WHERE w.id={alias}.id AND w.cwe IN ({placeholders})) "
            f"AND (lower({alias}.description) LIKE '%web%' OR lower({alias}.description) LIKE '%http%')",
            list(_WEB_CWES))


_FACET_PATTERNS = {
    category: re.compile('|'.join(re.escape(term).replace('_', '.').replace('%', '.*') for term in terms),
                         re.ASCII | re.IGNORECASE | re.DOTALL)
    for category, terms in {'Web Applications': _WEB_PRODUCTS, **_PRODUCT_TERMS}.items()
}


def vulnerability_category_counts(connection):
    # Stream the existing (id,vendor,product) index once. Cache repeated product
    # pairs per request and count each category once per CVE.
    @lru_cache(maxsize=8192)
    def categories_for(vendor, product):
        fields = [(value or '').split('\0', 1)[0] for value in (vendor, product)]
        return tuple(category for category, pattern in _FACET_PATTERNS.items()
                     if any(pattern.search(field) for field in fields))

    counts = dict.fromkeys(VULNERABILITY_CATEGORIES, 0)
    web_condition, web_args = _web_cwe_condition('c')
    web_ids = {row[0] for row in connection.execute('SELECT c.id FROM cves c WHERE ' + web_condition, web_args)}
    facets = connection.execute('''SELECT p.id,p.vendor,p.product FROM cve_products p
        WHERE EXISTS (SELECT 1 FROM cves c WHERE c.id=p.id) ORDER BY p.id''')
    for identifier, rows in groupby(facets, key=lambda row: row[0]):
        matched = set()
        for _, vendor, product in rows:
            matched.update(categories_for(vendor, product))
        if 'Web Applications' in matched:
            web_ids.add(identifier)
        for category in matched:
            counts[category] += 1
    counts['Web Applications'] = len(web_ids)
    condition, args = vulnerability_condition('Documented Zero-Days')
    counts['Documented Zero-Days'] = connection.execute(
        'SELECT COUNT(*) FROM cves c WHERE ' + condition, args
    ).fetchone()[0]
    return [{'category': category, 'count': count} for category, count in counts.items()]


def incident_condition(category, alias='i'):
    if category not in INCIDENT_CATEGORIES:
        return '0', []
    if category == 'India-related incidents':
        return (
            f"""EXISTS (
                SELECT 1 FROM incident_claims g
                WHERE g.incident_id={alias}.id AND g.kind='geography'
                AND g.verification_status IN ('confirmed','reported')
                AND (
                    lower(g.claim_text) LIKE '%in india%'
                    OR lower(g.claim_text) LIKE '%india-based%'
                    OR lower(g.claim_text) LIKE '%indian organization%'
                    OR lower(g.claim_text) LIKE '%indian victim%'
                )
                AND lower(g.claim_text) NOT LIKE '%no india%'
                AND lower(g.claim_text) NOT LIKE '%not in india%'
            )""",
            [],
        )
    values = _INCIDENT_CATEGORY_VALUES.get(category, (category.lower(),))
    return (
        f"lower({alias}.category) IN (" + ','.join('?' for _ in values) + ')',
        list(values),
    )


def incident_category_counts(connection):
    results = []
    for category in INCIDENT_CATEGORIES:
        condition, arguments = incident_condition(category)
        total = connection.execute(
            f"SELECT COUNT(*) FROM incidents i WHERE i.status='published' AND {condition}",
            arguments,
        ).fetchone()[0]
        results.append({'category': category, 'count': total})
    return results
