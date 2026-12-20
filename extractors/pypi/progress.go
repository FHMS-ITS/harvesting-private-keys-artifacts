package main

import "producer"

const (
	progressFileName = "progress.json"
	progressVersion  = 1
)

type Progress struct {
	Version     int    `json:"version"`
	LastProject string `json:"last_project"`
	UpdatedAt   int64  `json:"updated_at"`
}

func LoadProgress(stateDir string) (Progress, bool, error) {
	var p Progress
	ok, err := producer.LoadJSON(stateDir, progressFileName, &p)
	if err != nil {
		return Progress{}, false, err
	}
	return p, ok, nil
}

func WriteProgress(stateDir string, p Progress) error {
	return producer.WriteJSONAtomic(stateDir, progressFileName, p)
}

func resumeAfter(projects []string, lastProject string) []string {
	if lastProject == "" {
		return projects
	}
	for i, p := range projects {
		if p == lastProject {
			return projects[i+1:]
		}
	}
	return projects
}
