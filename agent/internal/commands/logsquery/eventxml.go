package logsquery

import (
	"bytes"
	"encoding/xml"
	"strconv"
	"time"
)

// eventSystemXML is the <System> subset of a rendered
// Windows event. Only these fields are consumed; any
// other rendered content is discarded by the decoder.
type eventSystemXML struct {
	Provider struct {
		Name string `xml:"Name,attr"`
	} `xml:"Provider"`
	EventID struct {
		Text string `xml:",chardata"`
	} `xml:"EventID"`
	Level struct {
		Text string `xml:",chardata"`
	} `xml:"Level"`
	TimeCreated struct {
		SystemTime string `xml:"SystemTime,attr"`
	} `xml:"TimeCreated"`
}

type eventXMLDocument struct {
	System *eventSystemXML `xml:"System"`
}

// parsedEvent is one rendered Windows event in neutral
// form, before level normalisation.
type parsedEvent struct {
	ts       time.Time
	level    int
	eventID  string
	provider string
}

// parseEventXML extracts the system properties of one
// rendered event. Missing or malformed system properties
// make the event unparseable.
func parseEventXML(data []byte) (parsedEvent, bool) {
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var doc eventXMLDocument
	if err := decoder.Decode(&doc); err != nil || doc.System == nil {
		return parsedEvent{}, false
	}
	ts, err := time.Parse(time.RFC3339Nano, doc.System.TimeCreated.SystemTime)
	if err != nil {
		return parsedEvent{}, false
	}
	level, err := strconv.Atoi(doc.System.Level.Text)
	if err != nil {
		return parsedEvent{}, false
	}
	return parsedEvent{
		ts:       ts.UTC(),
		level:    level,
		eventID:  doc.System.EventID.Text,
		provider: doc.System.Provider.Name,
	}, true
}
