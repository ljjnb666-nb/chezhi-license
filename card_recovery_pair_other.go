//go:build !linux

package main

import (
	"context"
	"errors"
)

func cardRecoveryPairCommand(context.Context,[]string)error{
	return errors.New("paired backup publisher requires the reviewed Linux/Android filesystem and native tools")
}
