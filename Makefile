.PHONY: run build test check fmt clean reset

run:
	go run .

build:
	go build -o bin/otp .

test:
	go test ./...

# what CI would run, and what to run before pushing
check: fmt
	go vet ./...
	go test ./...

fmt:
	gofmt -l -w .

clean:
	rm -rf bin

# drops the local database, so the next run starts with no accounts
reset:
	rm -f otp.db
