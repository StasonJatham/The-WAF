package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/csv"
	"encoding/hex"
	"fmt"
	"io"
	"math/bits"
	"mime"
	"mime/multipart"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Field numbers are the wire order in engine/lib.rs.
const geoMask uint64 = 127<<36 | 1<<61
const bodyMask uint64 = 255<<28 | 7<<56
const inspectBytes = 128 << 10

type region struct {
	country, continent, city, region string
	asn                              int64
	eu                               bool
}
type geoTable map[netip.Prefix]region

// Validation and policy reloads share the same immutable dataset. Replace
// the CSV atomically to publish a new version on the next compilation.
var cachedGeo struct {
	sync.Mutex
	file os.FileInfo
	db   geoTable
}

func loadGeo() (geoTable, error) {
	f, err := os.Open(os.Getenv("WAF_GEO_FILE"))
	if err != nil {
		return nil, fmt.Errorf("configure WAF_GEO_FILE with a readable GeoIP CSV")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("WAF_GEO_FILE must be a regular CSV file")
	}
	cachedGeo.Lock()
	defer cachedGeo.Unlock()
	if old := cachedGeo.file; old != nil && os.SameFile(info, old) && old.Size() == info.Size() && old.ModTime() == info.ModTime() {
		return cachedGeo.db, nil
	}

	reader := csv.NewReader(f)
	reader.FieldsPerRecord = 7
	db := geoTable{}
	for i := 1; ; i++ {
		row, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("invalid GeoIP CSV row %d", i)
		}
		prefix, e1 := netip.ParsePrefix(row[0])
		asn, e2 := strconv.ParseUint(row[3], 10, 32)
		eu, e3 := strconv.ParseBool(row[6])
		_, dup := db[prefix]
		if e1 != nil || e2 != nil || e3 != nil || dup || prefix != prefix.Masked() || !countryCode.MatchString(row[1]) || !countryCode.MatchString(row[2]) {
			return nil, fmt.Errorf("invalid GeoIP CSV row %d", i)
		}
		db[prefix] = region{strings.ToUpper(row[1]), strings.ToUpper(row[2]), row[4], row[5], int64(asn), eu}
	}
	if len(db) == 0 {
		return nil, fmt.Errorf("empty GeoIP CSV")
	}
	cachedGeo.file, cachedGeo.db = info, db
	return db, nil
}
func (db geoTable) lookup(ip string) (region, bool) {
	a, err := netip.ParseAddr(ip)
	if err == nil {
		a = a.Unmap()
		for i := a.BitLen(); i >= 0; i-- {
			if g, ok := db[netip.PrefixFrom(a, i).Masked()]; ok {
				return g, true
			}
		}
	}
	return region{}, false
}

func (b *buffer) integer(n int64) { *b = binary.LittleEndian.AppendUint64(*b, uint64(n)) }
func (b *buffer) boolean(v bool) {
	if v {
		b.number(1)
	} else {
		b.number(0)
	}
}
func (b *buffer) array(vs []string) {
	b.number(len(vs))
	for _, v := range vs {
		b.str(v)
	}
}

type replayBody struct {
	io.Reader
	io.Closer
}
type bodyFields struct {
	data                        []byte
	size                        int64
	truncated                   bool
	form, parts                 url.Values
	files, types, names, values []string
}

func inspectBody(r *http.Request, mask uint64, media string, params map[string]string) (bodyFields, error) {
	x := bodyFields{size: r.ContentLength}
	if r.Body == nil || r.Body == http.NoBody {
		return x, nil
	}
	if r.ContentLength >= 0 && mask&bodyMask&^(1<<28|1<<30) == 0 {
		x.truncated = x.size > inspectBytes
		return x, nil
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, inspectBytes+1))
	if err != nil {
		return x, err
	}
	r.Body = replayBody{io.MultiReader(bytes.NewReader(data), r.Body), r.Body}
	if x.size < 0 {
		x.size = int64(len(data))
	}
	x.truncated = len(data) > inspectBytes
	x.data = data[:min(len(data), inspectBytes)]
	if x.truncated {
		return x, nil
	}
	if media == "application/x-www-form-urlencoded" && mask&(1<<31|3<<34) != 0 {
		x.form, _ = url.ParseQuery(string(data))
		for pair := range strings.SplitSeq(string(data), "&") {
			if pair == "" {
				continue
			}
			k, v, _ := strings.Cut(pair, "=")
			name, e1 := url.QueryUnescape(k)
			value, e2 := url.QueryUnescape(v)
			if e1 == nil && e2 == nil {
				x.names = append(x.names, name)
				x.values = append(x.values, value)
			}
		}
	}
	if media == "multipart/form-data" && mask&(3<<32|7<<56) != 0 {
		x.parts = url.Values{}
		reader := multipart.NewReader(bytes.NewReader(data), params["boundary"])
		for {
			p, e := reader.NextPart()
			if e == io.EOF {
				break
			}
			if e != nil {
				return x, e
			}
			v, e := io.ReadAll(p)
			if e != nil {
				return x, e
			}
			if f := p.FileName(); f != "" {
				x.files = append(x.files, f)
			}
			x.types = append(x.types, p.Header.Get("Content-Type"))
			k := p.FormName()
			x.names = append(x.names, k)
			x.values = append(x.values, string(v))
			x.parts.Add(k, string(v))
		}
	}
	return x, nil
}

func (w *WAF) extra(b *buffer, r *http.Request, ip string, now time.Time, normalized, scheme string) error {
	mask := w.mask
	var g region
	var found bool
	if mask&geoMask != 0 {
		if ip == "" {
			ip = (&protection{}).identity(r)
		}
		g, found = w.geo.lookup(ip)
	}
	if mask&(31<<42|3<<59) != 0 {
		if now.IsZero() {
			now = time.Now()
		}
		now = now.UTC()
	}
	var body bodyFields
	var media string
	if mask&(bodyMask|1<<27) != 0 {
		var params map[string]string
		if mask&(1<<27|1<<31|15<<32|7<<56) != 0 {
			media, params, _ = mime.ParseMediaType(r.Header.Get("Content-Type"))
		}
		if mask&bodyMask != 0 {
			var err error
			body, err = inspectBody(r, mask, media, params)
			if err != nil {
				return err
			}
		}
	}
	var keys, vals []string
	if mask&(3<<23) != 0 {
		for k, vs := range r.Header {
			for _, v := range vs {
				keys = append(keys, strings.ToLower(k))
				vals = append(vals, v)
			}
		}
	}
	var names, values []string
	if mask&(3<<25) != 0 {
		for pair := range strings.SplitSeq(r.URL.RawQuery, "&") {
			if pair == "" {
				continue
			}
			k, v, _ := strings.Cut(pair, "=")
			names = append(names, k)
			values = append(values, v)
		}
	}
	for m := mask &^ ((1 << 19) - 1); m != 0; m &= m - 1 {
		i := bits.TrailingZeros64(m)
		switch i {
		case 19:
			b.str(strings.TrimPrefix(path.Ext(normalized), "."))
		case 20:
			b.str(strings.TrimPrefix(path.Ext(r.URL.EscapedPath()), "."))
		case 21:
			b.str(scheme + "://" + r.Host + r.URL.RequestURI())
		case 22:
			var languages []string
			for _, line := range r.Header.Values("Accept-Language") {
				for item := range strings.SplitSeq(line, ",") {
					lang, _, _ := strings.Cut(item, ";")
					if lang = strings.TrimSpace(lang); lang != "" {
						languages = append(languages, lang)
					}
				}
			}
			b.array(languages)
		case 23:
			b.array(keys)
		case 24:
			b.array(vals)
		case 25:
			b.array(names)
		case 26:
			b.array(values)
		case 27:
			b.str(media)
		case 28:
			b.integer(body.size)
		case 29:
			b.number(len(body.data))
			*b = append(*b, body.data...)
		case 30:
			b.boolean(body.truncated)
		case 31:
			b.pairs(body.form, false)
		case 32:
			b.array(body.files)
		case 33:
			b.array(body.types)
		case 34:
			if media == "application/x-www-form-urlencoded" {
				b.array(body.names)
			} else {
				b.number(0)
			}
		case 35:
			if media == "application/x-www-form-urlencoded" {
				b.array(body.values)
			} else {
				b.number(0)
			}
		case 36:
			b.str(g.country)
		case 37:
			b.str(g.continent)
		case 38:
			b.integer(g.asn)
		case 39:
			b.str(g.city)
		case 40:
			b.str(g.region)
		case 41:
			b.boolean(g.eu)
		case 42:
			b.integer(now.Unix())
		case 43:
			b.integer(now.UnixMilli())
		case 44:
			b.integer(int64(now.Hour()))
		case 45:
			b.integer(int64(now.Weekday()))
		case 46:
			b.integer(int64(now.Minute()))
		case 47, 48, 49, 50, 51, 52, 53, 54:
			t := r.TLS
			if i == 49 {
				b.boolean(t != nil && len(t.PeerCertificates) > 0)
				continue
			}
			if i == 50 {
				b.boolean(t != nil && len(t.VerifiedChains) > 0)
				continue
			}
			value := ""
			if t != nil {
				if i == 47 && t.Version != 0 {
					value = strings.ReplaceAll(tls.VersionName(t.Version), " ", "")
				}
				if i == 48 && t.CipherSuite != 0 {
					value = tls.CipherSuiteName(t.CipherSuite)
				}
				if len(t.PeerCertificates) > 0 {
					cert := t.PeerCertificates[0]
					switch i {
					case 51:
						value = cert.Subject.String()
					case 52:
						value = cert.Issuer.String()
					case 53:
						value = cert.SerialNumber.Text(16)
					case 54:
						sum := sha256.Sum256(cert.Raw)
						value = hex.EncodeToString(sum[:])
					}
				}
			}
			b.str(value)
		case 55:
			b.args(r.URL.RawQuery)
		case 56:
			b.pairs(body.parts, false)
		case 57:
			if media == "multipart/form-data" {
				b.array(body.names)
			} else {
				b.number(0)
			}
		case 58:
			if media == "multipart/form-data" {
				b.array(body.values)
			} else {
				b.number(0)
			}
		case 59:
			b.str(now.Format("2006-01-02"))
		case 60:
			b.str(now.Format("15:04"))
		case 61:
			b.boolean(found)
		}
	}
	return nil
}
func (b *buffer) args(query string) {
	args := map[string][]string{}
	for pair := range strings.SplitSeq(query, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		args[k] = append(args[k], v)
	}
	b.pairs(args, false)
}
