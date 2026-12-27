import UIKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication,
                     didFinishLaunchingWithOptions options: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let window = UIWindow(frame: UIScreen.main.bounds)
        window.rootViewController = ResourceController()
        window.makeKeyAndVisible()
        self.window = window
        return true
    }
}

final class ResourceController: UIViewController {
    private let result = UILabel()
    private let input = UITextField()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        let title = UILabel()
        title.text = "Vemo Shield"
        title.font = .preferredFont(forTextStyle: .largeTitle)
        title.textColor = .systemTeal
        result.text = "Resource locked"
        result.numberOfLines = 0
        result.accessibilityIdentifier = "result"
        input.isSecureTextEntry = true
        input.autocapitalizationType = .none
        input.autocorrectionType = .no
        input.keyboardType = .asciiCapable
        input.borderStyle = .roundedRect
        input.placeholder = "64-digit resource key"
        input.accessibilityIdentifier = "access"
        let button = UIButton(type: .system)
        button.setTitle("Unlock", for: .normal)
        button.addTarget(self, action: #selector(unlock), for: .touchUpInside)
        input.addTarget(self, action: #selector(unlock), for: .editingDidEndOnExit)
        let stack = UIStackView(arrangedSubviews: [title, result, input, button])
        stack.axis = .vertical
        stack.spacing = 18
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: view.safeAreaLayoutGuide.trailingAnchor, constant: -24),
            stack.centerYAnchor.constraint(equalTo: view.safeAreaLayoutGuide.centerYAnchor, constant: -86),
            input.heightAnchor.constraint(equalToConstant: 44),
            button.heightAnchor.constraint(equalToConstant: 44)
        ])
    }

    @objc private func unlock() {
        let key = (input.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        input.text = ""
        input.resignFirstResponder()
        struct Message: Decodable { let message: String }
        do {
            guard let url = Bundle.main.url(forResource: "shield", withExtension: "vsa")
                else { throw ShieldResource.Failure.invalid }
            let clear = try ShieldResource.open(Data(contentsOf: url), key: key)
            result.text = try JSONDecoder().decode(Message.self, from: clear).message
        } catch {
            result.text = "Access denied"
        }
    }
}
