// Generate the guest-only configuration on stdout, without touching /etc.
package main

import (
	"archive/tar"
	"log"
	"os"
	"strings"

	"aegisadmin/backend/internal/domain/honeypots"
)

func main() {
	c := honeypots.Defaults()
	c.Mode = "protect"
	for i := range c.Traps {
		c.Traps[i].Active = true
	}
	files, err := c.Files([]string{"127.0.0.0/8", "::1"})
	if err != nil {
		log.Fatal(err)
	}
	out := tar.NewWriter(os.Stdout)
	for path, body := range files {
		if !strings.HasPrefix(path, "/etc/fail2ban/") && !strings.HasPrefix(path, "/etc/ufw/") {
			continue
		}
		if err = out.WriteHeader(&tar.Header{Name: strings.TrimPrefix(path, "/"), Mode: 0600, Size: int64(len(body))}); err != nil {
			log.Fatal(err)
		}
		if _, err = out.Write([]byte(body)); err != nil {
			log.Fatal(err)
		}
	}
	if err = out.Close(); err != nil {
		log.Fatal(err)
	}
}
