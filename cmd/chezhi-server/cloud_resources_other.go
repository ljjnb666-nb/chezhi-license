//go:build !linux

package main

import "time"

func loadCloudResources(time.Time)*cloudResourceView{return nil}
func loadCloudController(time.Time)*cloudControllerView{return nil}
func loadCloudRuntime(time.Time)*cloudRuntimeView{return nil}
func loadCloudOpsEntry(time.Time)*cloudOpsEntryView{return nil}
