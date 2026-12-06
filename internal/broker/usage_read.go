package broker

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"

	"keybroker/internal/config"
)

// Cost-format shortcuts, so the parser switches read against the config
// constants they must stay equal to.
const (
	costFormatOpenAI    = config.CostFormatOpenAI
	costFormatAnthropic = config.CostFormatAnthropic
)

// Limits on what the usage reader keeps in memory (KB-010). A response
// larger than these is not buffered: its usage counts as unknown, and the
// broker fails closed (blocks the service's spend for the day). Threat: an
// upstream, or anything that made it answer, streaming an unbounded body at
// the broker must not be able to exhaust its memory.
const (
	maxJSONUsageBody = 4 << 20 // 4 MiB for a non-streaming JSON body
	maxSSELine       = 1 << 20 // 1 MiB per SSE line
)

// tokenUsage is the raw token count read from one response, before any
// price is applied. A count the response did not carry stays unknown; it
// never becomes 0 by accident.
type tokenUsage struct {
	input    int64
	inputOK  bool
	output   int64
	outputOK bool
}

// usageAccumulator collects the token counts of one response body while
// the bytes stream past (KB-010). The broker tees the raw upstream body
// into it, before redaction, so the client keeps receiving bytes as they
// arrive and the accumulator never sees a redacted byte. Write never
// fails: a body that cannot be parsed leaves the counts unknown, which the
// broker treats as fail closed, and never breaks the response stream.
type usageAccumulator struct {
	format string // "openai" or "anthropic" (config.CostFormat*)
	json   bool   // response was application/json (or no Content-Type)

	buf       []byte // JSON body, capped at maxJSONUsageBody
	oversized bool   // body or line passed its cap; usage is unknown

	// SSE keeps no history: each complete line is parsed the moment its
	// newline arrives and only the running counts survive it, so memory is
	// bounded by maxSSELine (the pending partial line) no matter how long
	// the stream runs. pending holds the bytes of the line not yet
	// terminated; a Write may split a line anywhere.
	pending []byte

	// openai: the last chunk carrying a non-null usage wins.
	oaiIn, oaiOut     int64
	oaiInOK, oaiOutOK bool
	// anthropic: input side from message_start, output from the last
	// message_delta (its usage.output_tokens is cumulative).
	in, out             int64
	inOK, outOK         bool
	cacheAdd, cacheRead int64
	cacheAddOK          bool
	cacheReadOK         bool
}

// newUsageAccumulator builds the reader for one response. contentType
// selects the parsing mode: text/event-stream reads SSE lines, anything
// else (including an absent Content-Type) is read as a JSON body.
func newUsageAccumulator(contentType, format string) *usageAccumulator {
	a := &usageAccumulator{format: format}
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return a
	}
	a.json = true
	return a
}

// Write implements io.Writer. A line may arrive split across any number of
// Write calls: bytes accumulate in pending until the terminating newline
// arrives, then the complete line is parsed and dropped. The maxSSELine cap
// applies to the whole line, pending part included; a line over the cap
// makes the usage unknown.
func (a *usageAccumulator) Write(p []byte) (int, error) {
	if a.json {
		if !a.oversized {
			if len(a.buf)+len(p) > maxJSONUsageBody {
				a.oversized = true
				a.buf = nil
			} else {
				a.buf = append(a.buf, p...)
			}
		}
		return len(p), nil
	}
	for len(p) > 0 {
		if i := bytes.IndexByte(p, '\n'); i >= 0 {
			a.pending = append(a.pending, p[:i]...)
			a.consumeLine(a.pending)
			a.pending = a.pending[:0]
			p = p[i+1:]
			continue
		}
		a.pending = append(a.pending, p...)
		p = nil
		if len(a.pending) > maxSSELine {
			// One enormous line, unterminated so far: the usage in this
			// stream cannot be trusted anymore, but the client keeps
			// getting its bytes.
			a.oversized = true
			a.pending = a.pending[:0]
		}
	}
	return len(p), nil
}

// consumeLine parses one complete SSE line and folds its chunk into the
// running counts. Non-data lines, "[DONE]" and non-JSON payloads are
// skipped, not errors.
func (a *usageAccumulator) consumeLine(line []byte) {
	line = bytes.TrimSuffix(line, []byte("\r"))
	payload, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return
	}
	payload = bytes.TrimSpace(payload)
	if len(payload) == 0 || string(payload) == "[DONE]" {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(payload, &m) != nil {
		return // not JSON: an event type this chunk does not carry
	}
	a.consumeChunk(m)
}

// finish parses everything seen so far and returns the token counts.
// known is false when the counts must be treated as unknown: an oversized
// body, a JSON body that does not parse, or a stream cut off before its
// usage arrived. A final line the stream never terminated (no trailing
// newline) is parsed here.
func (a *usageAccumulator) finish() (u tokenUsage, known bool) {
	if a.json {
		if a.oversized || len(a.buf) == 0 {
			return tokenUsage{}, false
		}
		return a.finishJSON(a.buf)
	}
	if a.oversized {
		return tokenUsage{}, false
	}
	if len(a.pending) > 0 {
		a.consumeLine(a.pending)
		a.pending = a.pending[:0]
	}
	return a.finishStream()
}

// finishJSON reads the token counts of a complete non-streaming JSON body.
func (a *usageAccumulator) finishJSON(raw []byte) (tokenUsage, bool) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return tokenUsage{}, false
	}
	usage, ok := m["usage"]
	if !ok {
		return tokenUsage{}, false
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(usage, &fields); err != nil {
		return tokenUsage{}, false
	}
	switch a.format {
	case costFormatOpenAI:
		in, inOK := nonNegInt(fields["prompt_tokens"])
		if !inOK {
			return tokenUsage{}, false
		}
		// Embeddings responses carry no completion_tokens; absent means 0.
		out := int64(0)
		if raw, ok := fields["completion_tokens"]; ok {
			o, ok := nonNegInt(raw)
			if !ok {
				return tokenUsage{}, false
			}
			out = o
		}
		return tokenUsage{input: in, inputOK: true, output: out, outputOK: true}, true
	case costFormatAnthropic:
		in, inOK := nonNegInt(fields["input_tokens"])
		out, outOK := nonNegInt(fields["output_tokens"])
		if !inOK || !outOK {
			return tokenUsage{}, false
		}
		// Cached tokens count as input (at the input price, which
		// over-counts cache reads: the safe side). Absent cache fields are 0.
		if ca, ok := nonNegInt(fields["cache_creation_input_tokens"]); ok {
			in += ca
		}
		if cr, ok := nonNegInt(fields["cache_read_input_tokens"]); ok {
			in += cr
		}
		return tokenUsage{input: in, inputOK: true, output: out, outputOK: true}, true
	}
	return tokenUsage{}, false
}

// consumeChunk folds one SSE JSON chunk into the running counts.
func (a *usageAccumulator) consumeChunk(m map[string]json.RawMessage) {
	switch a.format {
	case costFormatOpenAI:
		raw, ok := m["usage"]
		if !ok || string(raw) == "null" {
			return // this chunk carries no usage; a later one may
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return
		}
		if in, ok := nonNegInt(fields["prompt_tokens"]); ok {
			a.oaiIn, a.oaiInOK = in, true
		}
		if out, ok := nonNegInt(fields["completion_tokens"]); ok {
			a.oaiOut, a.oaiOutOK = out, true
		}
	case costFormatAnthropic:
		var typ string
		if json.Unmarshal(m["type"], &typ) != nil {
			return
		}
		switch typ {
		case "message_start":
			a.consumeAnthropicMessageStart(m)
		case "message_delta":
			a.consumeAnthropicMessageDelta(m)
		}
	}
}

// consumeAnthropicMessageStart reads message.usage: the input-side counts,
// including both cache fields, charged at the input price.
func (a *usageAccumulator) consumeAnthropicMessageStart(m map[string]json.RawMessage) {
	var msg map[string]json.RawMessage
	if json.Unmarshal(m["message"], &msg) != nil {
		return
	}
	usage, ok := msg["usage"]
	if !ok {
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(usage, &fields) != nil {
		return
	}
	if in, ok := nonNegInt(fields["input_tokens"]); ok {
		a.in, a.inOK = in, true
	}
	if ca, ok := nonNegInt(fields["cache_creation_input_tokens"]); ok {
		a.cacheAdd, a.cacheAddOK = ca, true
	}
	if cr, ok := nonNegInt(fields["cache_read_input_tokens"]); ok {
		a.cacheRead, a.cacheReadOK = cr, true
	}
}

// consumeAnthropicMessageDelta reads usage.output_tokens, which is
// cumulative, so the last delta seen wins.
func (a *usageAccumulator) consumeAnthropicMessageDelta(m map[string]json.RawMessage) {
	usage, ok := m["usage"]
	if !ok {
		return
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(usage, &fields) != nil {
		return
	}
	if out, ok := nonNegInt(fields["output_tokens"]); ok {
		a.out, a.outOK = out, true
	}
}

// finishStream reduces the streamed counts to the final tokenUsage.
func (a *usageAccumulator) finishStream() (tokenUsage, bool) {
	switch a.format {
	case costFormatOpenAI:
		if !a.oaiInOK {
			return tokenUsage{}, false
		}
		out := int64(0)
		if a.oaiOutOK {
			out = a.oaiOut
		}
		return tokenUsage{input: a.oaiIn, inputOK: true, output: out, outputOK: true}, true
	case costFormatAnthropic:
		// The stream cut off before message_start or before any
		// message_delta: the cost cannot be read.
		if !a.inOK || !a.outOK {
			return tokenUsage{}, false
		}
		in := a.in
		if a.cacheAddOK {
			in += a.cacheAdd
		}
		if a.cacheReadOK {
			in += a.cacheRead
		}
		return tokenUsage{input: in, inputOK: true, output: a.out, outputOK: true}, true
	}
	return tokenUsage{}, false
}

// nonNegInt decodes one JSON token count. Only non-negative integers
// count: a negative count, a float, a null or an absent value is unknown.
// Callers decide whether unknown is acceptable for a given field.
func nonNegInt(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, false
	}
	var n json.Number
	if err := json.Unmarshal(raw, &n); err != nil {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil || i < 0 {
		return 0, false
	}
	return i, true
}

// costMicroUSD computes the price of one response in micro-dollars:
//
//	ceil(input * inputPerMTokMicro / 1e6) + ceil(output * outputPerMTokMicro / 1e6)
//
// The per-million-token prices are micro-dollars (config.ParseDecimalMicroUSD
// bounds them at 9,999,999,999,999). known is false when a usage count is
// unknown or a product would overflow int64; on overflow the cost is
// unknown and the caller fails closed (blocks the service), never charging
// a wrapped-around number.
func costMicroUSD(u tokenUsage, inputPerMTokMicro, outputPerMTokMicro int64) (cost int64, known bool) {
	if !u.inputOK || !u.outputOK {
		return 0, false
	}
	const maxSafe = int64(math.MaxInt64 / 4) // room for both terms plus the ceil
	if u.input > maxSafe || u.output > maxSafe || inputPerMTokMicro > maxSafe || outputPerMTokMicro > maxSafe {
		return 0, false
	}
	in := u.input * inputPerMTokMicro
	out := u.output * outputPerMTokMicro
	inCost := (in + 999_999) / 1_000_000 // ceil division
	outCost := (out + 999_999) / 1_000_000
	total := inCost + outCost
	if total < 0 {
		return 0, false
	}
	return total, true
}
