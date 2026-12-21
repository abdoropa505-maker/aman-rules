.PHONY: all test measure sample clean

all: test measure sample

test:
	python3 -m unittest discover -s tests -v

measure:
	python3 measure.py .

sample:
	./sample/run.sh

clean:
	rm -rf sample/work
