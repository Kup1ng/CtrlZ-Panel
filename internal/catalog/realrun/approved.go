// Package realrun is the real data run R1 of p6-catalog 17.7: it fetches the sources the owner allowed, with the product's own
// client, judges each with the importer's own rules, builds the tables, and prints counts and hashes. It is run by a manual
// GitHub job through `ctrlz-release catalog r1` and keeps nothing: the files live in a temporary directory that is removed before
// it returns. The one upstream text it prints is each licence, whole and behind `r1 text| `, so that a person reads what they pin;
// no name of a list and no byte of one is printed.
package realrun

// ApprovedOn is the day the owner allowed the table of sources and sizes (Plan.md D167 item 12). It is the `announced` date that
// Apply gives a pinned source in the run's copy of the registry. It is never written to sources.yaml: there `announced` makes
// every panel built from the file fetch the source, and the owner's yes is for GitHub Actions alone.
const ApprovedOn = "2026-12-23"

// Approved lists the sources of that table, in the order of the registry. It is written out and is not a filter over the registry,
// so that a source added later is not fetched by this run, and not pinned by `r1-pin`, until a person adds it here after asking
// the owner (fixed rule 4). The cuts of the geosite export are not listed: they are read from the export and fetch nothing.
func Approved() []string {
	return []string{
		"hagezi/light", "hagezi/multi", "hagezi/pro", "hagezi/pro.plus", "hagezi/ultimate", "hagezi/tif", "hagezi/tif.medium", "hagezi/tif.mini",
		"hagezi/nsfw", "hagezi/fake", "hagezi/social", "hagezi/anti.piracy", "hagezi/urlshortener", "hagezi/doh-vpn-proxy-bypass",
		"hagezi/gambling", "hagezi/dyndns", "hagezi/native.amazon", "hagezi/native.lgwebos", "hagezi/native.roku", "hagezi/native.samsung",
		"hagezi/native.xiaomi", "hagezi/native.huawei", "hagezi/native.vivo", "hagezi/native.oppo-realme",
		"shadowwhisperer/adult", "shadowwhisperer/ai", "shadowwhisperer/cryptocurrency", "shadowwhisperer/dating", "shadowwhisperer/scam",
		"ut1/dating", "ut1/drogue", "ut1/filehosting", "ut1/games",
		"oisd/nsfw", "oisd/small", "oisd/big",
		"stevenblack/fakenews", "stevenblack/unified",
		"nocoin", "perflyst/smarttv", "phishing-database", "durablenapkin",
		"1hosts/lite", "1hosts/xtra", "adguard-dns",
		"hagezi-nrd",
		"geosite",
		"bootmortis",
		"dbip",
	}
}
