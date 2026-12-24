CILIUM_VERSION := $(shell go list -m -f '{{.Version}}' github.com/cilium/cilium | cut -c2-)

BIN_DIR := $(shell pwd)/../bin
CACHE_DIR := $(shell pwd)/../cache
TOOLS_DIR := $(BIN_DIR)/download

POLICY_VIEWER := $(BIN_DIR)/npv
HELM := helm --content-cache $(CACHE_DIR)/helm/content

# Avoid using SHA here
# https://github.com/kubernetes-sigs/kind/issues/4028
CILIUM_IMAGE := quay.io/cilium/cilium:v1.18.6
CILIUM_CHART := oci://quay.io/cilium/charts/cilium:1.18.6@sha256:e6af2ea4c95ed5e439152814927c83ccce7188d49a7815f6a1f5181804e89a20
CERT_MANAGER_CHART := oci://quay.io/jetstack/charts/cert-manager:v1.20.3@sha256:ef5cf71fc9494e8b06b2f7450e9e31fcb6b78bca1af415f6e2149e744e98faa2
TRUST_MANAGER_CHART := oci://quay.io/jetstack/charts/trust-manager:v0.24.0@sha256:805f23e6f4debcca444a7d70e43e7e3a540b52f43298e114e1daeb850ba49017

DOCKER_PLATFORM = linux/$(shell docker version --format '{{.Server.Arch}}')
DOCKER_BUILD_ARGS := --build-arg GOPROXY=$(shell go env GOPROXY)
ifneq ($(wildcard $(HOME)/.netrc),)
# Pass Takumi Guard credentials to the build when the runner has them.
DOCKER_BUILD_ARGS += --secret id=netrc,src=$(HOME)/.netrc
endif

DEPLOYMENT_REPLICAS ?= 1

##@ Basic

.PHONY: help
help: ## Display this help
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Test

.PHONY: wait-for-workloads
wait-for-workloads:
	kubectl wait --for=condition=Available --all deployments --all-namespaces --timeout=10m
	kubectl wait --for=condition=Ready --all pods --all-namespaces --timeout=10m

.PHONY: start
start:
	@# https://kind.sigs.k8s.io/docs/user/known-issues/#unable-to-kind-load-docker-images
	docker pull --platform $(DOCKER_PLATFORM) $(CILIUM_IMAGE)
	kind create cluster --config testdata/cluster.yaml
	mkdir -p $(CACHE_DIR)
	docker save --platform $(DOCKER_PLATFORM) $(CILIUM_IMAGE) -o $(CACHE_DIR)/cilium-image.tar
	kind load image-archive $(CACHE_DIR)/cilium-image.tar
	rm -f $(CACHE_DIR)/cilium-image.tar
	$(HELM) install cilium $(CILIUM_CHART) \
		--version $$(echo $(CILIUM_IMAGE) | cut -d: -f2 | cut -c2-) \
		--namespace kube-system \
		--set envoy.enabled=false \
		--set image.pullPolicy=IfNotPresent \
		--set ipam.mode=kubernetes

	$(HELM) install cert-manager $(CERT_MANAGER_CHART) \
		--namespace cert-manager \
		--create-namespace \
		--set crds.enabled=true

	$(HELM) install trust-manager $(TRUST_MANAGER_CHART) \
		--namespace cert-manager
	$(MAKE) --no-print-directory wait-for-workloads

	cd ..; docker build $(DOCKER_BUILD_ARGS) . -t cilium-agent-proxy:dev
	kind load docker-image cilium-agent-proxy:dev

	kustomize build testdata | kubectl apply -f -
	$(MAKE) --no-print-directory wait-for-workloads

run-test-pod-%:
	@# https://github.com/orgs/aquaproj/discussions/2964
	@echo Hello | yq > /dev/null
	cat testdata/template/testhttpd.yaml | \
		yq '.metadata.namespace = "$(NAMESPACE)"' | \
		yq '.metadata.name = "$*"' | \
		yq '.spec.replicas = $(DEPLOYMENT_REPLICAS)' | \
		yq '.spec.selector.matchLabels = {"test": "$*"}' | \
		yq '.spec.template.metadata.labels = {"test": "$*", "group": "test"}' | \
		kubectl apply -f -

run-ubuntu-pod-%:
	@# https://github.com/orgs/aquaproj/discussions/2964
	@echo Hello | yq > /dev/null
	cat testdata/template/ubuntu.yaml | \
		yq '.metadata.name = "$*"' | \
		yq '.spec.replicas = $(DEPLOYMENT_REPLICAS)' | \
		yq '.spec.selector.matchLabels = {"test": "$*"}' | \
		yq '.spec.template.metadata.labels = {"test": "$*", "group": "test"}' | \
		kubectl apply -f -

.PHONY: install-test-pod
install-test-pod:
	$(MAKE) --no-print-directory run-ubuntu-pod-self
	$(MAKE) --no-print-directory NAMESPACE=test-l3 run-test-pod-l3-ingress-explicit-allow-all
	$(MAKE) --no-print-directory NAMESPACE=test-l3 run-test-pod-l3-ingress-implicit-deny-all
	$(MAKE) --no-print-directory NAMESPACE=test-l3 run-test-pod-l3-ingress-explicit-deny-all
	$(MAKE) --no-print-directory NAMESPACE=test-l3 run-test-pod-l3-egress-implicit-deny-all
	$(MAKE) --no-print-directory NAMESPACE=test-l3 run-test-pod-l3-egress-explicit-deny-all

	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-ingress-explicit-allow-any
	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-ingress-explicit-allow-tcp
	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-ingress-explicit-deny-any
	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-ingress-explicit-deny-udp
	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-egress-explicit-deny-any
	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-egress-explicit-deny-tcp
	$(MAKE) --no-print-directory NAMESPACE=test-l4 run-test-pod-l4-ingress-all-allow-tcp
	$(MAKE) --no-print-directory wait-for-workloads

	# Cilium-agents on different nodes may simultaneously create multiple CiliumIdentities for a same set of labels.
	# To enforce the following test deployment to use a same CiliumIdentity, we first create it with replicas=1 and then upscale.
	$(MAKE) --no-print-directory DEPLOYMENT_REPLICAS=2 run-ubuntu-pod-self
	$(MAKE) --no-print-directory DEPLOYMENT_REPLICAS=2 NAMESPACE=test-l3 run-test-pod-l3-ingress-explicit-allow-all
	$(MAKE) --no-print-directory wait-for-workloads

	kubectl apply -f testdata/policy/cidr-group.yaml
	kubectl apply -f testdata/policy/l3.yaml
	kubectl apply -f testdata/policy/l4.yaml
	cat testdata/policy/l3.yaml | yq '.metadata.name = (.metadata.name + "-specs") | .specs = [.spec] | del(.spec)' | kubectl apply -f-
	cat testdata/policy/l4.yaml | yq '.metadata.name = (.metadata.name + "-specs") | .specs = [.spec] | del(.spec)' | kubectl apply -f-

.PHONY: install-policy-viewer
install-policy-viewer:
	$(MAKE) -C ../ build
	PODNAME=$$(kubectl get po -l app=ubuntu -o name | cut -d'/' -f2); \
	kubectl cp testdata/onboard $${PODNAME}:/tmp/; \
	kubectl exec $${PODNAME} -- chmod +x /tmp/onboard; \
	kubectl exec $${PODNAME} -- /tmp/onboard; \
	kubectl cp $(POLICY_VIEWER) $${PODNAME}:/tmp/; \
	kubectl exec $${PODNAME} -- chmod +x /tmp/npv; \
	kubectl cp $$(aqua which kubectl) $${PODNAME}:/tmp/kubectl; \
	kubectl exec $${PODNAME} -- chmod +x /tmp/kubectl; \
	kubectl cp $$(aqua which yq) $${PODNAME}:/tmp/yq; \
	kubectl exec $${PODNAME} -- chmod +x /tmp/yq

.PHONY: pilot
pilot:
	@PODNAME=$$(kubectl get po -l app=ubuntu -o name | cut -d'/' -f2); \
	kubectl exec -it $${PODNAME} -- bash

.PHONY: test
test:
	go test -v -race . -ginkgo.v -ginkgo.fail-fast

.PHONY: stop
stop:
	kind delete cluster
