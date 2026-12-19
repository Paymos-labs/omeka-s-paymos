<?php

/**
 * Minimal faithful Omeka S 4.x and Laminas stubs for standalone zero-dependency testing
 * across PHP 8.1, 8.2, 8.3, and 8.4 without requiring Composer install.
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

namespace Psr\Container {
    if (!interface_exists(ContainerInterface::class)) {
        interface ContainerInterface
        {
            public function get(string $id);

            public function has(string $id): bool;
        }
    }
}

namespace Laminas\ServiceManager {
    use Psr\Container\ContainerInterface;

    if (!interface_exists(ServiceLocatorInterface::class)) {
        interface ServiceLocatorInterface extends ContainerInterface
        {
        }
    }
}

namespace Laminas\ServiceManager\Factory {
    use Psr\Container\ContainerInterface;

    if (!interface_exists(FactoryInterface::class)) {
        interface FactoryInterface
        {
            public function __invoke(ContainerInterface $container, $requestedName, ?array $options = null);
        }
    }
}

namespace Laminas\ModuleManager\Feature {
    if (!interface_exists(ConfigProviderInterface::class)) {
        interface ConfigProviderInterface
        {
            public function getConfig();
        }
    }
}

namespace Laminas\Router\Http {
    if (!class_exists(Literal::class)) {
        class Literal
        {
        }
    }
}

namespace Laminas\EventManager {
    if (!interface_exists(EventInterface::class)) {
        interface EventInterface
        {
            public function getName();

            public function getTarget();

            public function getParams();

            public function getParam($name, $default = null);
        }
    }

    if (!class_exists(Event::class)) {
        class Event implements EventInterface
        {
            private string $name;
            private mixed $target;
            /** @var array<string, mixed> */
            private array $params;

            /**
             * @param array<string, mixed> $params
             */
            public function __construct(string $name = '', mixed $target = null, array $params = [])
            {
                $this->name = $name;
                $this->target = $target;
                $this->params = $params;
            }

            public function getName()
            {
                return $this->name;
            }

            public function getTarget()
            {
                return $this->target;
            }

            public function getParams()
            {
                return $this->params;
            }

            public function getParam($name, $default = null)
            {
                return array_key_exists($name, $this->params) ? $this->params[$name] : $default;
            }
        }
    }

    if (!interface_exists(SharedEventManagerInterface::class)) {
        interface SharedEventManagerInterface
        {
            public function attach($identifier, $eventName, callable $listener, $priority = 1);

            /**
             * @param list<string> $identifiers
             * @return list<callable>
             */
            public function getListeners(array $identifiers, $eventName);
        }
    }

    if (!class_exists(SharedEventManager::class)) {
        class SharedEventManager implements SharedEventManagerInterface
        {
            /** @var array<string, array<string, list<callable>>> */
            private array $listeners = [];

            public function attach($identifier, $eventName, callable $listener, $priority = 1)
            {
                $this->listeners[(string) $identifier][(string) $eventName][] = $listener;
            }

            public function getListeners(array $identifiers, $eventName)
            {
                $matched = [];
                foreach ($identifiers as $id) {
                    if (isset($this->listeners[$id][(string) $eventName])) {
                        foreach ($this->listeners[$id][(string) $eventName] as $listener) {
                            $matched[] = $listener;
                        }
                    }
                }

                return $matched;
            }
        }
    }

    if (!interface_exists(EventManagerInterface::class)) {
        interface EventManagerInterface
        {
            /** @param list<string> $identifiers */
            public function addIdentifiers(array $identifiers);

            /** @return list<string> */
            public function getIdentifiers();

            public function attach($eventName, callable $listener, $priority = 1);

            /** @param array<string, mixed> $argv */
            public function trigger($eventName, $target = null, $argv = []);
        }
    }

    if (!class_exists(EventManager::class)) {
        class EventManager implements EventManagerInterface
        {
            /** @var list<string> */
            private array $identifiers = [];
            /** @var array<string, list<callable>> */
            private array $listeners = [];
            private ?SharedEventManagerInterface $shared;

            /**
             * @param list<string> $identifiers
             */
            public function __construct(?SharedEventManagerInterface $shared = null, array $identifiers = [])
            {
                $this->shared = $shared;
                $this->identifiers = $identifiers;
            }

            public function addIdentifiers(array $identifiers)
            {
                foreach ($identifiers as $id) {
                    if (!in_array($id, $this->identifiers, true)) {
                        $this->identifiers[] = $id;
                    }
                }
            }

            public function getIdentifiers()
            {
                return $this->identifiers;
            }

            public function attach($eventName, callable $listener, $priority = 1)
            {
                $this->listeners[(string) $eventName][] = $listener;
            }

            public function trigger($eventName, $target = null, $argv = [])
            {
                $event = new Event((string) $eventName, $target, is_array($argv) ? $argv : []);
                foreach ($this->listeners[(string) $eventName] ?? [] as $listener) {
                    $listener($event);
                }
                if ($this->shared !== null) {
                    foreach ($this->shared->getListeners($this->identifiers, (string) $eventName) as $listener) {
                        $listener($event);
                    }
                }

                return $event;
            }
        }
    }

    if (!trait_exists(EventManagerAwareTrait::class)) {
        trait EventManagerAwareTrait
        {
            protected ?EventManagerInterface $events = null;

            public function setEventManager(EventManagerInterface $events)
            {
                $this->events = $events;

                return $this;
            }

            public function getEventManager(): EventManagerInterface
            {
                if ($this->events === null) {
                    $this->setEventManager(new EventManager());
                }

                return $this->events;
            }
        }
    }
}

namespace Laminas\Http\Header {
    if (!class_exists(GenericHeader::class)) {
        class GenericHeader
        {
            private string $name;
            private string $value;

            public function __construct(string $name, string $value)
            {
                $this->name = $name;
                $this->value = $value;
            }

            public function getFieldName(): string
            {
                return $this->name;
            }

            public function getFieldValue(): string
            {
                return $this->value;
            }
        }
    }
}

namespace Laminas\Http {
    use ArrayIterator;
    use IteratorAggregate;
    use Laminas\Http\Header\GenericHeader;
    use Traversable;

    if (!class_exists(Headers::class)) {
        /** @implements IteratorAggregate<int, GenericHeader> */
        class Headers implements IteratorAggregate
        {
            /** @var list<GenericHeader> */
            private array $items = [];

            public function addHeaderLine(string $name, string $value = ''): self
            {
                $this->items[] = new GenericHeader($name, $value);

                return $this;
            }

            public function clearHeaders(): self
            {
                $this->items = [];

                return $this;
            }

            public function get(string $name): ?GenericHeader
            {
                $target = strtolower($name);
                foreach ($this->items as $item) {
                    if (strtolower($item->getFieldName()) === $target) {
                        return $item;
                    }
                }

                return null;
            }

            /** @return array<string, string> */
            public function toArray(): array
            {
                $out = [];
                foreach ($this->items as $item) {
                    $out[$item->getFieldName()] = $item->getFieldValue();
                }

                return $out;
            }

            public function getIterator(): Traversable
            {
                return new ArrayIterator($this->items);
            }
        }
    }

    if (!class_exists(Request::class)) {
        class Request
        {
            private string $method = 'GET';
            private string $content = '';
            private Headers $headers;

            public function __construct()
            {
                $this->headers = new Headers();
            }

            public function setMethod(string $method): self
            {
                $this->method = $method;

                return $this;
            }

            public function getMethod(): string
            {
                return $this->method;
            }

            public function setContent(string $content): self
            {
                $this->content = $content;

                return $this;
            }

            public function getContent(): string
            {
                return $this->content;
            }

            public function getHeaders(): Headers
            {
                return $this->headers;
            }
        }
    }

    if (!class_exists(Response::class)) {
        class Response
        {
            private int $statusCode = 200;
            private string $content = '';
            private Headers $headers;

            public function __construct()
            {
                $this->headers = new Headers();
            }

            public function setStatusCode(int $code): self
            {
                $this->statusCode = $code;

                return $this;
            }

            public function getStatusCode(): int
            {
                return $this->statusCode;
            }

            public function setContent(string $content): self
            {
                $this->content = $content;

                return $this;
            }

            public function getContent(): string
            {
                return $this->content;
            }

            public function getHeaders(): Headers
            {
                return $this->headers;
            }
        }
    }
}

namespace Laminas\Http\PhpEnvironment {
    if (!class_exists(Request::class)) {
        class Request extends \Laminas\Http\Request
        {
        }
    }
}

namespace Laminas\Mvc {
    use Laminas\ServiceManager\ServiceLocatorInterface;

    if (!class_exists(MvcEvent::class)) {
        class MvcEvent
        {
            private object $application;

            public function __construct(ServiceLocatorInterface $serviceManager)
            {
                $this->application = new class($serviceManager) {
                    private ServiceLocatorInterface $sm;

                    public function __construct(ServiceLocatorInterface $sm)
                    {
                        $this->sm = $sm;
                    }

                    public function getServiceManager(): ServiceLocatorInterface
                    {
                        return $this->sm;
                    }
                };
            }

            public function getApplication(): object
            {
                return $this->application;
            }
        }
    }
}

namespace Laminas\Mvc\Controller {
    use Laminas\EventManager\EventManagerAwareTrait;
    use Laminas\Http\Request;
    use Laminas\Http\Response;

    if (!class_exists(AbstractController::class)) {
        abstract class AbstractController
        {
            use EventManagerAwareTrait;

            protected ?Request $request = null;
            protected ?Response $response = null;
            /** @var array<string, mixed> */
            protected array $postData = [];
            /** @var array<string, object> */
            protected array $plugins = [];

            public function setRequest(Request $request): void
            {
                $this->request = $request;
            }

            public function getRequest(): Request
            {
                if ($this->request === null) {
                    $this->request = new Request();
                }

                return $this->request;
            }

            public function setResponse(Response $response): void
            {
                $this->response = $response;
            }

            public function getResponse(): Response
            {
                if ($this->response === null) {
                    $this->response = new Response();
                }

                return $this->response;
            }

            /** @param array<string, mixed> $post */
            public function setPostData(array $post): void
            {
                $this->postData = $post;
            }

            public function setPlugin(string $name, object $plugin): void
            {
                $this->plugins[$name] = $plugin;
            }

            /**
             * Faithful Laminas AbstractController::plugin() lookup (no direct messenger() method exists).
             */
            public function plugin(string $name, ?array $options = null): object
            {
                if (array_key_exists($name, $this->plugins)) {
                    return $this->plugins[$name];
                }
                if ($name === 'params') {
                    return $this->params();
                }

                throw new \RuntimeException("Controller plugin not found: {$name}");
            }

            /**
             * Faithful Laminas MVC __call() dispatch to registered controller plugins.
             *
             * @param list<mixed> $params
             */
            public function __call(string $method, array $params): mixed
            {
                $plugin = $this->plugin($method);
                if (is_callable($plugin)) {
                    return $plugin(...$params);
                }

                return $plugin;
            }

            public function params(): object
            {
                $post = $this->postData;

                return new class($post) {
                    /** @var array<string, mixed> */
                    private array $post;

                    /** @param array<string, mixed> $post */
                    public function __construct(array $post)
                    {
                        $this->post = $post;
                    }

                    /** @return mixed */
                    public function fromPost(?string $param = null, mixed $default = null): mixed
                    {
                        if ($param === null) {
                            return $this->post;
                        }

                        return $this->post[$param] ?? $default;
                    }
                };
            }
        }
    }

    if (!class_exists(AbstractActionController::class)) {
        abstract class AbstractActionController extends AbstractController
        {
        }
    }
}

namespace Laminas\InputFilter {
    if (!class_exists(InputFilter::class)) {
        class InputFilter
        {
            /** @var array<string, array<string, mixed>> */
            private array $specs = [];

            /** @param array<string, mixed> $spec */
            public function add(array $spec): self
            {
                if (isset($spec['name']) && is_string($spec['name'])) {
                    $this->specs[$spec['name']] = $spec;
                }

                return $this;
            }

            /** @return array<string, array<string, mixed>> */
            public function getSpecs(): array
            {
                return $this->specs;
            }
        }
    }
}

namespace Laminas\Form {
    use Laminas\InputFilter\InputFilter;

    if (!class_exists(Element::class)) {
        class Element
        {
            private string $name;
            /** @var array<string, mixed> */
            private array $options;
            /** @var array<string, mixed> */
            private array $attributes;
            private mixed $value = null;

            /**
             * @param array<string, mixed> $options
             * @param array<string, mixed> $attributes
             */
            public function __construct(string $name = '', array $options = [], array $attributes = [])
            {
                $this->name = $name;
                $this->options = $options;
                $this->attributes = $attributes;
                if (array_key_exists('value', $attributes)) {
                    $this->value = $attributes['value'];
                }
            }

            public function getName(): string
            {
                return $this->name;
            }

            public function setOption(string $key, mixed $val): self
            {
                $this->options[$key] = $val;

                return $this;
            }

            public function getOption(string $key): mixed
            {
                return $this->options[$key] ?? null;
            }

            /** @return array<string, mixed> */
            public function getOptions(): array
            {
                return $this->options;
            }

            /** @return array<string, mixed> */
            public function getAttributes(): array
            {
                return $this->attributes;
            }

            public function setValue(mixed $value): self
            {
                $this->value = $value;

                return $this;
            }

            public function getValue(): mixed
            {
                return $this->value;
            }
        }
    }

    if (!class_exists(Form::class)) {
        class Form
        {
            private ?string $name;
            /** @var array<string, mixed> */
            private array $options;
            /** @var array<string, Element> */
            private array $elements = [];
            private InputFilter $inputFilter;
            /** @var array<string, mixed> */
            private array $data = [];
            /** @var array<string, list<string>> */
            private array $messages = [];

            /** @param array<string, mixed> $options */
            public function __construct(?string $name = null, array $options = [])
            {
                $this->name = $name;
                $this->options = $options;
                $this->inputFilter = new InputFilter();
            }

            /** @param array<string, mixed> $spec */
            public function add(array $spec): self
            {
                $name = (string) ($spec['name'] ?? '');
                $type = (string) ($spec['type'] ?? Element::class);
                $options = is_array($spec['options'] ?? null) ? $spec['options'] : [];
                $attributes = is_array($spec['attributes'] ?? null) ? $spec['attributes'] : [];
                $element = class_exists($type) ? new $type($name, $options, $attributes) : new Element($name, $options, $attributes);
                $this->elements[$name] = $element;

                return $this;
            }

            public function has(string $name): bool
            {
                return array_key_exists($name, $this->elements);
            }

            public function get(string $name): Element
            {
                return $this->elements[$name];
            }

            /** @return array<string, Element> */
            public function getElements(): array
            {
                return $this->elements;
            }

            public function getInputFilter(): InputFilter
            {
                return $this->inputFilter;
            }

            /** @param array<string, mixed> $data */
            public function setData(array $data): self
            {
                $this->data = $data;
                foreach ($this->elements as $name => $el) {
                    if ($el instanceof Element\Csrf) {
                        continue;
                    }
                    if (array_key_exists($name, $data)) {
                        $el->setValue($data[$name]);
                    }
                }

                return $this;
            }

            public function prepare(): self
            {
                return $this;
            }

            public function isValid(): bool
            {
                $this->messages = [];
                foreach ($this->elements as $name => $el) {
                    if ($el instanceof Element\Csrf) {
                        $submitted = isset($this->data[$name]) && is_string($this->data[$name]) ? $this->data[$name] : '';
                        if ($submitted === '' || !hash_equals((string) $el->getValue(), $submitted)) {
                            $this->messages[$name] = ['Invalid or missing CSRF token.'];
                        }
                    }
                }

                return $this->messages === [];
            }

            /** @return array<string, mixed> */
            public function getData(): array
            {
                $out = [];
                foreach ($this->elements as $name => $el) {
                    if (array_key_exists($name, $this->data)) {
                        $out[$name] = $this->data[$name];
                    } else {
                        $out[$name] = $el->getValue();
                    }
                }

                return $out;
            }

            /** @return array<string, list<string>> */
            public function getMessages(): array
            {
                return $this->messages;
            }
        }
    }
}

namespace Laminas\Form\Element {
    use Laminas\Form\Element;

    if (!class_exists(Text::class)) {
        class Text extends Element {}
    }
    if (!class_exists(Password::class)) {
        class Password extends Element {}
    }
    if (!class_exists(Checkbox::class)) {
        class Checkbox extends Element {}
    }
    if (!class_exists(Url::class)) {
        class Url extends Element {}
    }
    if (!class_exists(Number::class)) {
        class Number extends Element {}
    }
    if (!class_exists(Select::class)) {
        class Select extends Element {}
    }
    if (!class_exists(Csrf::class)) {
        class Csrf extends Element
        {
            /**
             * @param array<string, mixed> $options
             * @param array<string, mixed> $attributes
             */
            public function __construct(string $name = '', array $options = [], array $attributes = [])
            {
                parent::__construct($name, $options, $attributes);
                $this->setValue('csrf_tok_' . bin2hex(random_bytes(8)));
            }
        }
    }
}

namespace Laminas\View\Renderer {
    use Laminas\Form\Element;
    use Laminas\Form\Form;

    if (!class_exists(PhpRenderer::class)) {
        class PhpRenderer
        {
            private string $viewBasePath;
            private ?string $canonicalBaseUrl;
            /** @var list<string> */
            public array $stylesheets = [];

            public function __construct(string $viewBasePath = '', ?string $canonicalBaseUrl = null)
            {
                $this->viewBasePath = $viewBasePath !== '' ? $viewBasePath : dirname(__DIR__, 2) . '/view';
                $this->canonicalBaseUrl = $canonicalBaseUrl;
            }

            /**
             * Simulate Laminas View Url helper (including Omeka S subdirectory installs).
             *
             * @param array<string, mixed> $params
             * @param array<string, mixed> $options
             */
            public function url(string $name, array $params = [], array $options = []): string
            {
                if ($this->canonicalBaseUrl === null) {
                    throw new \RuntimeException('Route url helper not configured.');
                }
                if ($name === 'paymos-webhook') {
                    return rtrim($this->canonicalBaseUrl, '/') . '/paymos/webhook';
                }

                throw new \RuntimeException("Unknown route: {$name}");
            }

            public function headLink(): object
            {
                $renderer = $this;

                return new class($renderer) {
                    private PhpRenderer $renderer;

                    public function __construct(PhpRenderer $renderer)
                    {
                        $this->renderer = $renderer;
                    }

                    public function appendStylesheet(string $href): self
                    {
                        $this->renderer->stylesheets[] = $href;

                        return $this;
                    }
                };
            }

            public function assetUrl(string $file, ?string $module = null): string
            {
                return '/modules/' . ($module ?? 'Omeka') . '/asset/' . ltrim($file, '/');
            }

            /** @param array<string, mixed> $vars */
            public function partial(string $template, array $vars = []): string
            {
                $path = rtrim($this->viewBasePath, '/\\') . '/' . ltrim($template, '/') . '.phtml';
                if (!is_file($path)) {
                    throw new \RuntimeException("View partial not found: {$path}");
                }
                extract($vars, EXTR_SKIP);
                ob_start();
                include $path;

                return (string) ob_get_clean();
            }

            public function formCollection(Form $form, bool $wrap = true): string
            {
                $html = '';
                foreach ($form->getElements() as $element) {
                    $name = htmlspecialchars($element->getName(), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $type = match (true) {
                        $element instanceof Element\Password => 'password',
                        $element instanceof Element\Checkbox => 'checkbox',
                        $element instanceof Element\Url      => 'url',
                        $element instanceof Element\Number   => 'number',
                        $element instanceof Element\Csrf     => 'hidden',
                        default                              => 'text',
                    };
                    $val = $element instanceof Element\Password
                        ? ''
                        : htmlspecialchars((string) ($element->getValue() ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $info = htmlspecialchars((string) ($element->getOption('info') ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    $html .= '<div class="field">';
                    if ($info !== '') {
                        $html .= '<span class="field-description">' . $info . '</span>';
                    }
                    $html .= '<input type="' . $type . '" name="' . $name . '" value="' . $val . '">';
                    $html .= '</div>';
                }

                return $html;
            }
        }
    }
}

namespace Omeka\Module {
    use Laminas\EventManager\EventManagerAwareTrait;
    use Laminas\EventManager\SharedEventManagerInterface;
    use Laminas\ModuleManager\Feature\ConfigProviderInterface;
    use Laminas\Mvc\Controller\AbstractController;
    use Laminas\Mvc\MvcEvent;
    use Laminas\ServiceManager\ServiceLocatorInterface;
    use Laminas\View\Renderer\PhpRenderer;

    if (!class_exists(AbstractModule::class)) {
        abstract class AbstractModule implements ConfigProviderInterface
        {
            use EventManagerAwareTrait;

            protected ?ServiceLocatorInterface $serviceLocator = null;

            public function onBootstrap(MvcEvent $event)
            {
                $this->setServiceLocator($event->getApplication()->getServiceManager());
                $sm = $this->getServiceLocator();
                if ($sm !== null && $sm->has('SharedEventManager')) {
                    $this->attachListeners($sm->get('SharedEventManager'));
                }
            }

            public function install(ServiceLocatorInterface $serviceLocator)
            {
            }

            public function uninstall(ServiceLocatorInterface $serviceLocator)
            {
            }

            public function upgrade($oldVersion, $newVersion, ServiceLocatorInterface $serviceLocator)
            {
            }

            public function getConfigForm(PhpRenderer $renderer)
            {
            }

            public function handleConfigForm(AbstractController $controller)
            {
            }

            public function attachListeners(SharedEventManagerInterface $sharedEventManager)
            {
            }

            public function getConfig()
            {
                return [];
            }

            public function setServiceLocator(ServiceLocatorInterface $serviceLocator)
            {
                $this->serviceLocator = $serviceLocator;
            }

            public function getServiceLocator()
            {
                return $this->serviceLocator;
            }
        }
    }
}

namespace Omeka\Api\Representation {
    if (!class_exists(SiteRepresentation::class)) {
        class SiteRepresentation
        {
            private string $slug;

            public function __construct(string $slug = 'archive')
            {
                $this->slug = $slug;
            }

            public function slug(): string
            {
                return $this->slug;
            }
        }
    }

    if (!class_exists(SitePageRepresentation::class)) {
        class SitePageRepresentation
        {
            private string $slug;

            public function __construct(string $slug = 'donate')
            {
                $this->slug = $slug;
            }

            public function slug(): string
            {
                return $this->slug;
            }
        }
    }

    if (!class_exists(SitePageBlockRepresentation::class)) {
        class SitePageBlockRepresentation
        {
            /** @var array<string, mixed> */
            private array $data;

            /** @param array<string, mixed> $data */
            public function __construct(array $data = [])
            {
                $this->data = $data;
            }

            /** @return array<string, mixed> */
            public function data(): array
            {
                return $this->data;
            }

            public function dataValue(string $key, mixed $default = null): mixed
            {
                return array_key_exists($key, $this->data) ? $this->data[$key] : $default;
            }
        }
    }
}

namespace Omeka\Entity {
    if (!class_exists(SitePageBlock::class)) {
        class SitePageBlock
        {
            /** @var array<string, mixed> */
            private array $data;

            /** @param array<string, mixed> $data */
            public function __construct(array $data = [])
            {
                $this->data = $data;
            }

            /** @return array<string, mixed> */
            public function getData(): array
            {
                return $this->data;
            }

            /** @param array<string, mixed> $data */
            public function setData(array $data): void
            {
                $this->data = $data;
            }
        }
    }
}

namespace Omeka\Stdlib {
    if (!class_exists(ErrorStore::class)) {
        class ErrorStore
        {
            /** @var array<string, list<string>> */
            private array $errors = [];

            public function addError(string $key, string $message): void
            {
                $this->errors[$key][] = $message;
            }

            public function hasErrors(): bool
            {
                return $this->errors !== [];
            }

            /** @return array<string, list<string>> */
            public function getErrors(): array
            {
                return $this->errors;
            }
        }
    }
}

namespace Omeka\Site\BlockLayout {
    use Laminas\View\Renderer\PhpRenderer;
    use Omeka\Api\Representation\SitePageBlockRepresentation;
    use Omeka\Api\Representation\SitePageRepresentation;
    use Omeka\Api\Representation\SiteRepresentation;
    use Omeka\Entity\SitePageBlock;
    use Omeka\Stdlib\ErrorStore;

    if (!interface_exists(BlockLayoutInterface::class)) {
        interface BlockLayoutInterface
        {
            public function getLabel();

            public function prepareForm(PhpRenderer $view);

            public function prepareRender(PhpRenderer $view);

            public function onHydrate(SitePageBlock $block, ErrorStore $errorStore);

            public function form(
                PhpRenderer $view,
                SiteRepresentation $site,
                ?SitePageRepresentation $page = null,
                ?SitePageBlockRepresentation $block = null
            );

            public function render(PhpRenderer $view, SitePageBlockRepresentation $block);

            public function getFulltextText(PhpRenderer $view, SitePageBlockRepresentation $block);
        }
    }

    if (!class_exists(AbstractBlockLayout::class)) {
        abstract class AbstractBlockLayout implements BlockLayoutInterface
        {
            public function prepareForm(PhpRenderer $view)
            {
            }

            public function prepareRender(PhpRenderer $view)
            {
            }

            public function onHydrate(SitePageBlock $block, ErrorStore $errorStore)
            {
            }

            public function getFulltextText(PhpRenderer $view, SitePageBlockRepresentation $block)
            {
            }
        }
    }
}
