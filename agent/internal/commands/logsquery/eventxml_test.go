package logsquery

import "testing"

const sampleEventXML = `<?xml version="1.0" encoding="UTF-8"?>
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System>
<Provider Name="Service Control Manager" Guid="{555908d1-a6d7-516d-8d94-93f3af1358ad}"/>
<EventID>7036</EventID>
<Version>0</Version>
<Level>2</Level>
<TimeCreated SystemTime="2026-12-30T17:59:41.1234567Z"/>
<EventRecordID>12345</EventRecordID>
<Channel>System</Channel>
<Computer>host</Computer>
</System>
<EventData><Data>secret-ish user content the parser must ignore</Data></EventData>
</Event>`

func TestParseEventXML(t *testing.T) {
	parsed, ok := parseEventXML([]byte(sampleEventXML))
	if !ok {
		t.Fatal("sample event refused")
	}
	if parsed.provider != "Service Control Manager" {
		t.Errorf("provider = %q", parsed.provider)
	}
	if parsed.eventID != "7036" {
		t.Errorf("eventID = %q", parsed.eventID)
	}
	if got := levelRankFromWindows(parsed.level); got != levelError {
		t.Errorf("level rank = %d, want error", got)
	}
	if parsed.ts.Format("2006-01-02T15:04:05Z") != "2026-12-30T17:59:41Z" {
		t.Errorf("ts = %v", parsed.ts)
	}
}

func TestParseEventXMLRejects(t *testing.T) {
	bad := []string{
		"",
		"not xml",
		"<Event><System></System></Event>",
		"<Event><System><Level>x</Level><TimeCreated SystemTime='2026-12-30T17:00:00Z'/></System></Event>",
		"<Event><System><Level>2</Level><TimeCreated SystemTime='nope'/></System></Event>",
		"<Event></Event>",
	}
	for _, input := range bad {
		if _, ok := parseEventXML([]byte(input)); ok {
			t.Errorf("input %q accepted", input)
		}
	}
}
