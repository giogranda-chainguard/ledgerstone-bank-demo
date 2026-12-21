#!/usr/bin/env python3
"""
libraries-bulk-test-java.py — bulk validation of Chainguard Libraries (Java / Maven).

Ecosystem adapter over libraries_bulk_core. Packages are Maven coordinates
"group:artifact". A version is tested by requesting its jar from the registry
WITHOUT following redirects:
    HTTP 302  -> Chainguard-built in-house (redirect to CG object storage, has SBOM)
    HTTP 200  -> upstream fallback (proxied directly)
    HTTP 404  -> not served
Latest version + publish date (for cooldown) come from Maven Central's search API.

Caveats (surfaced in the report):
  * The Maven malware blocklist is small and currently has no OSV-sourced entries,
    so the "known malicious" bucket is limited to whatever the blocklist contains.
  * Maven Central has no public download ranking, so "commonly used" is a curated
    list of well-known coordinates and "not commonly used" is sampled from search.

Run via libraries-bulk-test-java.sh.
"""
import json
import os
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import libraries_bulk_core as core

REGISTRY = "libraries.cgr.dev"
MC = "https://search.maven.org/solrsearch/select"

# Curated well-known Maven coordinates (group:artifact) for the "common" bucket.
COMMON_COORDS = [
    "com.google.guava:guava", "com.google.code.gson:gson", "junit:junit",
    "org.junit.jupiter:junit-jupiter", "org.junit.jupiter:junit-jupiter-api",
    "org.slf4j:slf4j-api", "ch.qos.logback:logback-classic", "ch.qos.logback:logback-core",
    "org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-api",
    "com.fasterxml.jackson.core:jackson-databind", "com.fasterxml.jackson.core:jackson-core",
    "com.fasterxml.jackson.core:jackson-annotations", "org.apache.commons:commons-lang3",
    "commons-io:commons-io", "org.apache.commons:commons-collections4",
    "commons-codec:commons-codec", "org.apache.commons:commons-math3",
    "org.apache.commons:commons-text", "org.apache.commons:commons-compress",
    "org.apache.httpcomponents:httpclient", "org.apache.httpcomponents.client5:httpclient5",
    "com.squareup.okhttp3:okhttp", "com.squareup.retrofit2:retrofit",
    "com.google.protobuf:protobuf-java", "io.netty:netty-all", "io.netty:netty-common",
    "org.springframework:spring-core", "org.springframework:spring-context",
    "org.springframework:spring-web", "org.springframework:spring-webmvc",
    "org.springframework.boot:spring-boot", "org.springframework.boot:spring-boot-autoconfigure",
    "org.springframework.boot:spring-boot-starter-web", "org.hibernate.orm:hibernate-core",
    "com.mysql:mysql-connector-j", "org.postgresql:postgresql", "com.h2database:h2",
    "org.yaml:snakeyaml", "io.jsonwebtoken:jjwt-api", "org.mockito:mockito-core",
    "org.assertj:assertj-core", "org.hamcrest:hamcrest", "org.testng:testng",
    "org.projectlombok:lombok", "com.google.inject:guice", "com.google.dagger:dagger",
    "io.reactivex.rxjava3:rxjava", "io.projectreactor:reactor-core",
    "org.jetbrains.kotlin:kotlin-stdlib", "org.eclipse.jetty:jetty-server",
    "org.apache.tomcat.embed:tomcat-embed-core", "javax.servlet:javax.servlet-api",
    "jakarta.servlet:jakarta.servlet-api", "com.github.ben-manes.caffeine:caffeine",
    "redis.clients:jedis", "io.lettuce:lettuce-core", "org.mongodb:mongodb-driver-sync",
    "org.apache.kafka:kafka-clients", "org.apache.avro:avro",
    "org.apache.hadoop:hadoop-common", "com.amazonaws:aws-java-sdk-core",
    "software.amazon.awssdk:s3", "com.google.cloud:google-cloud-storage",
    "org.jsoup:jsoup", "org.apache.poi:poi", "org.apache.poi:poi-ooxml",
    "org.thymeleaf:thymeleaf", "org.freemarker:freemarker", "org.quartz-scheduler:quartz",
    "joda-time:joda-time", "net.bytebuddy:byte-buddy", "org.ow2.asm:asm",
    "org.javassist:javassist", "com.zaxxer:HikariCP", "org.apache.maven:maven-core",
    "org.apache.maven.plugins:maven-compiler-plugin", "com.typesafe:config",
    "org.json:json", "com.googlecode.json-simple:json-simple", "org.apache.zookeeper:zookeeper",
    "io.dropwizard.metrics:metrics-core", "io.micrometer:micrometer-core",
    "org.elasticsearch:elasticsearch", "com.google.code.findbugs:jsr305",
    "org.apache.commons:commons-pool2", "org.apache.commons:commons-dbcp2",
    "org.apache.velocity:velocity-engine-core", "org.eclipse.collections:eclipse-collections",
    "com.fasterxml.jackson.dataformat:jackson-dataformat-yaml", "org.apache.cxf:cxf-core",
    "org.apache.tika:tika-core", "com.itextpdf:itextpdf", "org.bouncycastle:bcprov-jdk18on",
    "org.mapstruct:mapstruct", "org.flywaydb:flyway-core", "org.liquibase:liquibase-core",
    "com.opencsv:opencsv", "org.apache.pdfbox:pdfbox",
]
# search terms used to discover long-tail artifacts for the "uncommon" bucket
UNCOMMON_TERMS = ["client", "server", "util", "json", "http", "spring", "logging",
                  "api", "core", "common", "security", "cloud", "parser", "cache",
                  "metrics", "connector", "adapter", "plugin", "codec", "crypto"]


class Adapter:
    ECOSYSTEM = "java"
    BLOCKLIST_ECO = "Maven"
    COMMON_DESC = "curated well-known Maven coordinates (group:artifact)"
    UNCOMMON_DESC = "long-tail artifacts sampled from Maven Central search"
    NOTES = ("Java caveats: the Maven malware blocklist is small (no OSV-sourced entries "
             "at run time), so the malicious bucket is limited; and Maven Central has no "
             "public download ranking, so 'common' is a curated coordinate list.")

    def __init__(self, out_dir):
        self.out_dir = out_dir
        self._meta = {}   # "group:artifact" -> {test_ver, age_days, exists, has_files}

    @staticmethod
    def norm(name):
        return name.lower()

    # ---- Maven Central helpers ------------------------------------------
    @staticmethod
    def _doc_meta(doc):
        p = doc.get("p", "")
        return {
            "test_ver": doc.get("latestVersion") or doc.get("v", ""),
            "age_days": core.age_days(doc.get("timestamp")),
            "exists": True,
            "has_files": p in ("jar", "bundle", "maven-plugin", ""),
        }

    def _lookup(self, coord):
        g, a = coord.split(":", 1)
        q = urllib.parse.urlencode({"q": f'g:"{g}" AND a:"{a}"', "rows": "1", "wt": "json"})
        status, body = core.get(f"{MC}?{q}")
        if status != 200:
            return None
        docs = json.loads(body).get("response", {}).get("docs", [])
        return self._doc_meta(docs[0]) if docs else None

    def load_lists(self, n_common, n_uncommon):
        common = COMMON_COORDS[:n_common] if n_common <= len(COMMON_COORDS) else COMMON_COORDS

        # discover long-tail artifacts + capture their latest version/date/packaging
        pool, seen = [], set(c.lower() for c in common)
        for term in UNCOMMON_TERMS:
            q = urllib.parse.urlencode({"q": term, "rows": "200", "wt": "json"})
            status, body = core.get(f"{MC}?{q}")
            if status != 200:
                continue
            for doc in json.loads(body).get("response", {}).get("docs", []):
                coord = f"{doc.get('g')}:{doc.get('a')}"
                if coord.lower() in seen:
                    continue
                seen.add(coord.lower())
                self._meta[coord] = self._doc_meta(doc)
                pool.append(coord)
        uncommon = core.spread(pool, n_uncommon)

        # prefetch metadata for the curated common coordinates (parallel, polite)
        def fill(c):
            m = self._lookup(c)
            if m:
                self._meta[c] = m
        with ThreadPoolExecutor(max_workers=6) as ex:
            list(ex.map(fill, common))
        return common, uncommon

    def resolve_legit(self, name):
        m = self._meta.get(name)
        if m:
            return m
        return self._lookup(name) or {"test_ver": "", "age_days": None,
                                       "exists": False, "has_files": False}

    def age_of(self, name, version):
        g, a = (name.split(":", 1) + [""])[:2] if ":" in name else (name, "")
        q = urllib.parse.urlencode({"q": f'g:"{g}" AND a:"{a}" AND v:"{version}"',
                                    "core": "gav", "rows": "1", "wt": "json"})
        status, body = core.get(f"{MC}?{q}")
        if status != 200:
            return None
        docs = json.loads(body).get("response", {}).get("docs", [])
        return core.age_days(docs[0].get("timestamp")) if docs else None

    def probe(self, name, test_ver):
        if not test_ver or ":" not in name:
            return {"served": False, "host": None, "cg_status": 0, "served_count": 0}
        g, a = name.split(":", 1)
        gp = g.replace(".", "/")
        auth = core.basic_auth()
        jar = f"https://{REGISTRY}/java/{gp}/{a}/{test_ver}/{a}-{test_ver}.jar"
        code = core.head_code(jar, basic=auth)
        if code == 302:
            return {"served": True, "host": "inhouse", "cg_status": code, "served_count": 1}
        if code == 200:
            return {"served": True, "host": "upstream", "cg_status": code, "served_count": 1}
        # not served for this version — does the artifact exist at all in the registry?
        meta = core.head_code(f"https://{REGISTRY}/java/{gp}/{a}/maven-metadata.xml", basic=auth)
        return {"served": False, "host": None, "cg_status": code,
                "served_count": 1 if meta == 200 else 0}


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.environ.get("OUT_DIR", os.path.join(here, "reports"))
    cfg = {
        "ORG": os.environ.get("ORG", "fakecorp.meme"),
        "N_COMMON": int(os.environ.get("N_COMMON", "100")),
        "N_UNCOMMON": int(os.environ.get("N_UNCOMMON", "400")),
        "N_MALWARE": int(os.environ.get("N_MALWARE", "200")),
        "COOLDOWN_DAYS": float(os.environ.get("COOLDOWN_DAYS", "7")),
        "MAX_WORKERS": int(os.environ.get("MAX_WORKERS", "12")),
        "OUT_DIR": out_dir,
        # Optional user-supplied list (one "group:artifact" per line). If it has
        # entries, it replaces common/uncommon. Override path with PACKAGES_FILE.
        "PACKAGES_FILE": os.environ.get("PACKAGES_FILE", os.path.join(here, "packages-java.txt")),
    }
    sys.exit(core.run(Adapter(out_dir), cfg))


if __name__ == "__main__":
    main()
