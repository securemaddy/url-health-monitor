.PHONY: test lint run demo-up demo-down

test:
	npm test

lint:
	npm run lint

run:
	npm start

demo-up:
	docker compose up --build -d

demo-down:
	docker compose down
