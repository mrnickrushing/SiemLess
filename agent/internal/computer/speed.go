package computer

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

const (
	speedBytes = 25 << 20
	speedLeast = 1 << 20 // less says little about a fast connection
	speedTime  = 12 * time.Second
)

// Speed downloads the file in the local config and says how many megabits arrived per second. It sends no credentials,
// and does not follow a redirect to another host.
func Speed(ctx context.Context, url string, rt http.RoundTripper) (float64, error) {
	ctx, cancel := context.WithTimeout(ctx, speedTime+10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "siemless-agent")
	req.Header.Set("Accept-Encoding", "identity") // compressed, it would look faster than it is
	c := &http.Client{Transport: rt, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 3 || next.URL.Host != via[0].URL.Host || next.URL.Scheme != "https" {
			return errors.New("speed_url leads to another address")
		}
		return nil
	}}
	resp, err := c.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errors.New("speed_url answers " + resp.Status)
	}
	start, n, buf := time.Now(), 0, make([]byte, 64<<10)
	body := io.LimitReader(resp.Body, speedBytes)
	for err == nil && time.Since(start) < speedTime {
		var k int
		k, err = body.Read(buf)
		n += k
	}
	took := time.Since(start).Seconds()
	if err != nil && err != io.EOF {
		return 0, err
	}
	if n < speedLeast || took <= 0 {
		return 0, errors.New("speed_url is too small: it takes a file of 1 MB or more")
	}
	return float64(n) * 8 / 1e6 / took, nil
}
