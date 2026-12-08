package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// The Stripe no-code connector (/api/v2/connectors/stripe, SC-5). The Stripe restricted key comes from --api-key,
// STRIPE_API_KEY or a prompt that doesn't echo, and is never printed. Connecting needs the vendor's consent: the text is
// shown and must be accepted (or --consent passed; --yes only skips the Live confirmation).

const stripeBase = "/connectors/stripe"

func connectorCmd(c *client, a args) error {
	if a.arg(0) != "stripe" {
		return errors.New("usage: licenserail connector stripe <status|connect|replace-key|rotate-webhook|settings|disconnect|prices|map|unmap|events|retry>")
	}
	switch a.arg(1) {
	case "status", "":
		return show(c, "GET", stripeBase, nil)
	case "connect", "replace-key":
		state, err := c.do("GET", stripeBase, nil)
		if err != nil {
			return err
		}
		connected, _ := state["connected"].(bool)
		if a.arg(1) == "connect" && connected {
			return errors.New("Stripe is already connected in this environment (use `connector stripe replace-key` to change the key)")
		}
		if a.arg(1) == "replace-key" && !connected {
			return errors.New("Stripe isn't connected in this environment (use `connector stripe connect`)")
		}
		if err := stripeConsent(a, state); err != nil {
			return err
		}
		key, err := stripeKey(a)
		if err != nil {
			return err
		}
		path := stripeBase
		if a.arg(1) == "replace-key" {
			path += "/key"
		}
		return show(c, "POST", path, map[string]interface{}{"apiKey": key, "consent": true})
	case "rotate-webhook":
		return show(c, "POST", stripeBase+"/rotate-webhook", nil)
	case "settings":
		body := map[string]interface{}{}
		if v := a.get("email-key"); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("--email-key %q: use true or false", v)
			}
			body["emailKey"] = b
		}
		if v := a.get("refund-action"); v != "" {
			if v != "suspend" && v != "revoke" && v != "none" {
				return fmt.Errorf("--refund-action %q: use suspend, revoke or none", v)
			}
			body["refundAction"] = v
		}
		if len(body) == 0 {
			return errors.New("settings needs --email-key true|false and/or --refund-action suspend|revoke|none")
		}
		return show(c, "PUT", stripeBase+"/settings", body)
	case "disconnect":
		confirm(a, c.cfg, "Disconnecting Stripe (new sales stop creating licenses)")
		return show(c, "DELETE", stripeBase, nil)
	case "prices":
		return list(c, stripeBase+"/prices", []string{"priceId", "stripeProductName", "unitAmount", "currency", "interval", "salesWaiting"})
	case "map":
		price := a.arg(2)
		if price == "" {
			return errors.New("usage: licenserail connector stripe map <price_...> --product <product> [--seats N (0 = unlimited)] [--feature a ...] [--duration 12m]")
		}
		product, err := productID(c, a.get("product"))
		if err != nil {
			return err
		}
		if product == "" {
			return errors.New("map needs --product <product id or code>")
		}
		body := map[string]interface{}{"productId": product}
		if n, ok, err := parseIntFlag(a, "seats"); err != nil {
			return err
		} else if ok {
			body["seatsPerUnit"] = n
		}
		if f := a.flags["feature"]; len(f) > 0 {
			body["features"] = f
		}
		set(body, "duration", a.get("duration"))
		return show(c, "PUT", stripeBase+"/prices/"+url.PathEscape(price), body)
	case "unmap":
		if a.arg(2) == "" {
			return errors.New("usage: licenserail connector stripe unmap <price_...>")
		}
		return show(c, "DELETE", stripeBase+"/prices/"+url.PathEscape(a.arg(2)), nil)
	case "events":
		return list(c, stripeBase+"/events"+q(map[string]string{"status": a.get("status"), "limit": a.get("limit"), "startingAfter": a.get("starting-after")}),
			[]string{"id", "type", "status", "objectId", "receivedAt", "result"})
	case "retry":
		if a.arg(2) == "" {
			return errors.New("usage: licenserail connector stripe retry <sce_...>")
		}
		return show(c, "POST", stripeBase+"/events/"+url.PathEscape(a.arg(2))+"/retry", nil)
	}
	return fmt.Errorf("unknown connector stripe command %q (run `licenserail help`)", a.arg(1))
}

// stripeConsent shows the consent text and the key's permissions; --consent accepts it, otherwise a person types y.
func stripeConsent(a args, state map[string]interface{}) error {
	fmt.Fprintln(os.Stderr, state["consentText"])
	if perms, ok := state["requiredPermissions"].([]interface{}); ok && len(perms) > 0 {
		fmt.Fprintln(os.Stderr, "The restricted key needs:")
		for _, p := range perms {
			fmt.Fprintf(os.Stderr, "  - %v\n", p)
		}
	}
	if a.bools["consent"] {
		return nil
	}
	if !stdinIsTerminal() {
		return errors.New("no terminal to ask for consent: pass --consent to accept the text above" + noTerminalHint())
	}
	fmt.Fprint(os.Stderr, "Accept? [y/N] ")
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.ToLower(strings.TrimSpace(line)) != "y" {
		return errors.New("not connected: consent not given")
	}
	return nil
}

// stripeKey: --api-key, then STRIPE_API_KEY, then a prompt without echo.
func stripeKey(a args) (string, error) {
	if v := strings.TrimSpace(a.get("api-key")); v != "" {
		fmt.Fprintln(os.Stderr, "Note: --api-key can stay in shell history and the process list; STRIPE_API_KEY or the prompt avoid that.")
		return v, nil
	}
	if a.bools["api-key"] {
		return "", errors.New("--api-key needs a value (or set STRIPE_API_KEY, or leave it out to be asked)")
	}
	if v := strings.TrimSpace(os.Getenv("STRIPE_API_KEY")); v != "" {
		return v, nil
	}
	if !stdinIsTerminal() {
		return "", errors.New("no terminal to ask for the Stripe key: pass --api-key or set STRIPE_API_KEY" + noTerminalHint())
	}
	fmt.Fprint(os.Stderr, "Stripe restricted key (rk_...; not shown while you type): ")
	key, err := readSecret()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if key = strings.TrimSpace(key); key == "" {
		return "", errors.New("no Stripe key given")
	}
	return key, nil
}
