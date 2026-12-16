package main

import (
	"crypto/x509"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestDeviceOwnershipAndRenewal(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "state"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := person{"sam", "AD", "sid-a"}
	other := person{"sam", "local", "sam"}
	issue := func(owner person, d deviceRequest, n int64) error {
		return db.Update(func(tx *bolt.Tx) error {
			return recordIssued(tx, owner, d, "android", &x509.Certificate{SerialNumber: big.NewInt(n), NotAfter: time.Now().Add(24 * time.Hour)})
		})
	}
	if err = issue(a, deviceRequest{Name: "我的手机"}, 21); err != nil {
		t.Fatal(err)
	}
	same := deviceRequest{ID: "15"}
	if err = issue(other, same, 22); err != errDevice {
		t.Fatal("another directory renewed employee certificate", err)
	}
	if err = issue(a, same, 23); err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		v, e := loadInventory(tx, a)
		if e != nil {
			return e
		}
		if len(v.Devices) != 1 || v.Devices[0].Name != "我的手机" || len(v.Devices[0].Certificates) != 2 || len(v.Events) != 2 {
			t.Fatal("incorrect renewal inventory")
		}
		now := time.Now()
		v.Devices[0].Revoked = &now
		return saveInventory(tx, a, v)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = issue(a, same, 24); err != errDevice {
		t.Fatal("revoked device renewed", err)
	}
}
