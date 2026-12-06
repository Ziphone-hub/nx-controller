// nx-agent-register performs manual HTTPS registration without applying network settings.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"nx-controller/internal/regprotocol"
)

const usage = "usage: nx-agent-register {register -url HTTPS -mac MAC -key-file PATH -token-file PATH -poll-file PATH | status -url HTTPS -poll-file PATH} [-ca-file PATH]"

func run(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || (args[0] != "register" && args[0] != "status") {
		return errors.New(usage)
	}

	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	endpoint := flags.String("url", "", "controller HTTPS origin")
	caFile := flags.String("ca-file", "", "trusted controller CA in PEM format")
	pollFile := flags.String("poll-file", "", "path to the private polling token")
	var mac, keyFile, tokenFile *string
	if args[0] == "register" {
		mac = flags.String("mac", "", "device WAN MAC address")
		keyFile = flags.String("key-file", "", "path to the WireGuard private key")
		tokenFile = flags.String("token-file", "", "path to the registration token")
	}
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *endpoint == "" || *pollFile == "" {
		return errors.New(usage)
	}
	if args[0] == "register" && (*mac == "" || *keyFile == "" || *tokenFile == "") {
		return errors.New(usage)
	}

	api, err := newAPI(*endpoint, *caFile)
	if err != nil {
		return err
	}
	defer api.client.CloseIdleConnections()

	var result regprotocol.Result
	if args[0] == "register" {
		result, err = register(ctx, api, *mac, *keyFile, *tokenFile, *pollFile)
	} else {
		result, err = registrationStatus(ctx, api, *pollFile)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func register(ctx context.Context, api *registrationAPI, mac, keyFile, tokenFile, pollFile string) (regprotocol.Result, error) {
	var result regprotocol.Result
	mac, err := regprotocol.CanonicalMAC(mac)
	if err != nil {
		return result, err
	}
	keyText, err := readPrivateFile(keyFile, false)
	if err != nil {
		return result, fmt.Errorf("read WireGuard private key: %w", err)
	}
	privateKey, err := regprotocol.ParsePrivateKey(keyText)
	if err != nil {
		return result, errors.New("invalid WireGuard private key")
	}
	publicKey := base64.StdEncoding.EncodeToString(privateKey.PublicKey().Bytes())
	token, err := readToken(tokenFile, false)
	if err != nil {
		return result, fmt.Errorf("read registration token: %w", err)
	}
	pollSecret, err := preparePollSecret(pollFile)
	if err != nil {
		return result, fmt.Errorf("save polling secret: %w", err)
	}
	if pollSecret == token {
		return result, errors.New("registration token and polling secret must be different")
	}

	var challenge regprotocol.Challenge
	err = api.call(ctx, http.MethodPost, regprotocol.ChallengePath, token,
		regprotocol.ChallengeRequest{MAC: mac, PublicKey: publicKey}, &challenge)
	if err != nil {
		return result, fmt.Errorf("request registration challenge: %w", err)
	}
	peer, err := regprotocol.ParsePublicKey(challenge.ServerKey)
	if err != nil {
		return result, errors.New("invalid registration challenge")
	}
	proof, err := regprotocol.Proof(privateKey, peer, challenge, mac, publicKey)
	if err != nil {
		return result, errors.New("cannot prove ownership for the registration challenge")
	}
	proof, err = regprotocol.BindPoll(proof, pollSecret)
	if err != nil {
		return result, errors.New("cannot bind proof to the polling secret")
	}
	err = api.call(ctx, http.MethodPost, regprotocol.RegisterPath, token,
		regprotocol.CompleteRequest{ChallengeID: challenge.ID, Proof: proof, PollSecret: pollSecret}, &result)
	if err != nil {
		return result, fmt.Errorf("complete registration: %w (polling secret retained)", err)
	}
	if err := validateResult(result); err != nil {
		return result, fmt.Errorf("confirm registration: %w (polling secret retained)", err)
	}
	return result, nil
}

func registrationStatus(ctx context.Context, api *registrationAPI, pollFile string) (regprotocol.Result, error) {
	var result regprotocol.Result
	pollSecret, err := readToken(pollFile, true)
	if err != nil {
		return result, fmt.Errorf("read polling secret: %w", err)
	}
	err = api.call(ctx, http.MethodGet, regprotocol.StatusPath, pollSecret, nil, &result)
	if err != nil {
		return result, fmt.Errorf("check registration status: %w", err)
	}
	return result, validateResult(result)
}

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "nx-agent-register:", err)
		os.Exit(exitStatus(err))
	}
}

func exitStatus(err error) int {
	var failure *responseError
	if errors.As(err, &failure) {
		if failure.registrationNotFound {
			return 3
		}
		if failure.status >= 400 && failure.status < 500 && failure.status != http.StatusTooManyRequests {
			return 4
		}
	}
	return 1
}
