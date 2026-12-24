package names

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
)

// The certificates crt.sh knows, asked of its open database: its web page
// gives up on domains with many.
const certificates = `SELECT DISTINCT cai.NAME_VALUE FROM certificate_and_identities cai
WHERE plainto_tsquery('certwatch', '%s') @@ identities(cai.CERTIFICATE) AND cai.NAME_VALUE ILIKE '%%.%s' LIMIT 100000`

func crtsh(ctx context.Context, addr, domain string, got func(string)) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.Close() })()
	// The PostgreSQL protocol, version 3: who we are, then one question.
	hello := binary.BigEndian.AppendUint32(nil, 3<<16)
	for _, s := range []string{"user", "guest", "database", "certwatch", ""} {
		hello = append(append(hello, s...), 0)
	}
	if _, err := c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(hello)+4)), hello...)); err != nil {
		return err
	}
	r := bufio.NewReaderSize(c, 1<<16)
	for asked := false; ; {
		kind, err := r.ReadByte()
		if err != nil {
			return err
		}
		var n uint32
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return err
		}
		if n < 4 || n > 1<<24 {
			return fmt.Errorf("a message of %d bytes", n)
		}
		b := make([]byte, n-4)
		if _, err := io.ReadFull(r, b); err != nil {
			return err
		}
		switch kind {
		case 'R':
			if len(b) < 4 || binary.BigEndian.Uint32(b) != 0 {
				return fmt.Errorf("it asks for a password")
			}
		case 'Z':
			if asked {
				return nil
			}
			asked = true
			q := fmt.Sprintf(certificates, domain, domain) + "\x00"
			if _, err := c.Write(append(binary.BigEndian.AppendUint32([]byte{'Q'}, uint32(len(q)+4)), q...)); err != nil {
				return err
			}
		case 'D':
			if len(b) > 6 {
				got(string(b[6:]))
			}
		case 'E':
			for _, f := range strings.Split(string(b), "\x00") {
				if strings.HasPrefix(f, "M") {
					return fmt.Errorf("%s", f[1:])
				}
			}
			return fmt.Errorf("it refused")
		}
	}
}
